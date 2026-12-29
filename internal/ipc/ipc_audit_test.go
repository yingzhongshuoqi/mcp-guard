package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

type auditMockServer struct {
	ln     Listener
	mu     sync.Mutex
	fail   bool
	seq    int64
	last   Request
	conns  map[Conn]struct{}
	subs   map[Conn]struct{}
	wg     sync.WaitGroup
}

func newAuditMockServer(ln Listener) *auditMockServer {
	return &auditMockServer{
		ln:    ln,
		conns: make(map[Conn]struct{}),
		subs:  make(map[Conn]struct{}),
	}
}

func (s *auditMockServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func(c Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

func (s *auditMockServer) close() {
	_ = s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	for sub := range s.subs {
		_ = sub.Close()
		delete(s.subs, sub)
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *auditMockServer) setFail(v bool) {
	s.mu.Lock()
	s.fail = v
	s.mu.Unlock()
}

func (s *auditMockServer) lastRequest() Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

func (s *auditMockServer) broadcast(ev Event) error {
	s.mu.Lock()
	subs := make([]Conn, 0, len(s.subs))
	for sub := range s.subs {
		subs = append(subs, sub)
	}
	s.mu.Unlock()

	for _, sub := range subs {
		if err := writeJSONLine(sub, ev); err != nil {
			return err
		}
	}
	return nil
}

func (s *auditMockServer) handleConn(c Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		delete(s.subs, c)
		s.mu.Unlock()
		_ = c.Close()
	}()

	reader := bufio.NewReader(c)
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			return
		}
		var req Request
		if jerr := json.Unmarshal(line, &req); jerr != nil {
			_ = writeJSONLine(c, Response{ID: req.ID, OK: false, Code: CodeInvalidRequest, Error: jerr.Error()})
			continue
		}

		switch req.Op {
		case OpRecordAudit:
			s.mu.Lock()
			s.last = req
			fail := s.fail
			if !fail && req.Audit != nil {
				s.seq++
			}
			seq := s.seq
			s.mu.Unlock()

			if req.Audit == nil {
				_ = writeJSONLine(c, Response{
					ID:    req.ID,
					OK:    false,
					Code:  CodeInvalidRequest,
					Error: "missing audit record",
				})
				continue
			}
			if fail {
				_ = writeJSONLine(c, Response{
					ID:    req.ID,
					OK:    false,
					Code:  CodeAuditUnavailable,
					Error: "sqlite ledger read-only",
				})
				continue
			}
			_ = writeJSONLine(c, Response{
				ID:             req.ID,
				OK:             true,
				AuditSeq:       seq,
				AuditEntryHash: "abc123def456",
			})

		case OpSubscribe:
			s.mu.Lock()
			s.subs[c] = struct{}{}
			s.mu.Unlock()
			_ = writeJSONLine(c, Response{ID: req.ID, OK: true})
			for {
				if _, rerr := reader.ReadByte(); rerr != nil {
					return
				}
			}

		default:
			_ = writeJSONLine(c, Response{
				ID:    req.ID,
				OK:    false,
				Code:  CodeInvalidRequest,
				Error: "unknown op",
			})
		}
	}
}

func TestRecordAuditRoundTripAndUnavailableUnwrap(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := newAuditMockServer(ln)
	go srv.serve()
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	rec := AuditRecord{
		TimestampUTC:      "2026-12-29T14:00:00.123456Z",
		TraceID:           "0123456789abcdef0123456789abcdef",
		SpanID:            "0123456789abcdef",
		SessionID:         "sess-audit-1",
		ServerID:          "srv-files",
		ToolName:          "write_file",
		ArgsSHA256:        "deadbeef",
		Decision:          "ALLOW",
		ErrorCode:         0,
		RiskLevel:         "high",
		TaintFlags:        1,
		LatencyUs:         420,
		ClassifierTimeout: true,
		OperationName:     "execute_tool",
		ToolCallID:        "call-99",
	}

	resp, err := client.RecordAudit(ctx, rec, true)
	if err != nil {
		t.Fatalf("RecordAudit(sync=true): %v", err)
	}
	if !resp.OK || resp.AuditSeq != 1 || resp.AuditEntryHash != "abc123def456" {
		t.Fatalf("unexpected RecordAudit response: %+v", resp)
	}

	gotReq := srv.lastRequest()
	if gotReq.Op != OpRecordAudit || !gotReq.AuditSync || gotReq.Audit == nil {
		t.Fatalf("unexpected server request: %+v", gotReq)
	}
	if *gotReq.Audit != rec {
		t.Fatalf("AuditRecord mismatch:\ngot:  %+v\nwant: %+v", *gotReq.Audit, rec)
	}

	// Async path (sync=false)
	resp2, err := client.RecordAudit(ctx, rec, false)
	if err != nil {
		t.Fatalf("RecordAudit(sync=false): %v", err)
	}
	if resp2.AuditSeq != 2 {
		t.Fatalf("AuditSeq = %d, want 2", resp2.AuditSeq)
	}
	if srv.lastRequest().AuditSync {
		t.Fatal("expected AuditSync=false on second RecordAudit call")
	}

	// Fail-closed audit unavailable unwrapping
	srv.setFail(true)
	_, err = client.RecordAudit(ctx, rec, true)
	if !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("expected errors.Is(err, ErrAuditUnavailable), got %v", err)
	}
	var remErr *RemoteError
	if !errors.As(err, &remErr) || remErr.Code != CodeAuditUnavailable {
		t.Fatalf("expected RemoteError with CodeAuditUnavailable, got %v", err)
	}
}

func TestRemoteErrorUnwrapVariants(t *testing.T) {
	auditErr := &RemoteError{Code: CodeAuditUnavailable, Message: "disk full"}
	if !errors.Is(auditErr, ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable unwrap, got %v", auditErr.Unwrap())
	}
	if errors.Is(auditErr, ErrPermissionDenied) {
		t.Fatal("audit error must not match ErrPermissionDenied")
	}

	permErr := &RemoteError{Code: CodePermissionDenied, Message: "denied"}
	if !errors.Is(permErr, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied unwrap, got %v", permErr.Unwrap())
	}
	if errors.Is(permErr, ErrAuditUnavailable) {
		t.Fatal("permission error must not match ErrAuditUnavailable")
	}

	otherErr := &RemoteError{Code: CodeInvalidRequest, Message: "bad"}
	if otherErr.Unwrap() != nil {
		t.Fatalf("expected nil unwrap for CodeInvalidRequest, got %v", otherErr.Unwrap())
	}
}

func TestEventTaintUpdatedSerializationAndSubscribe(t *testing.T) {
	ev := Event{
		Type:      EventTypeEvent,
		Event:     EventTaintUpdated,
		Reason:    "untrusted_external_read",
		SessionID: "sess-taint-42",
		TaintState: &TaintState{
			SessionID:    "sess-taint-42",
			TaintFlags:   3,
			ActiveTaints: []string{"TAINT_UNTRUSTED_EXTERNAL", "TAINT_SENSITIVE_READ"},
			TaintEpoch:   7,
			TaintReason:  "external tool output",
		},
	}

	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("json.Marshal(Event): %v", err)
	}
	var decoded Event
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(Event): %v", err)
	}
	if decoded.Type != EventTypeEvent || decoded.Event != EventTaintUpdated {
		t.Fatalf("unexpected decoded event header: %+v", decoded)
	}
	if decoded.SessionID != "sess-taint-42" || decoded.TaintState == nil {
		t.Fatalf("expected SessionID and TaintState, got %+v", decoded)
	}
	if decoded.TaintState.TaintEpoch != 7 || decoded.TaintState.TaintFlags != 3 || len(decoded.TaintState.ActiveTaints) != 2 {
		t.Fatalf("unexpected decoded TaintState: %+v", decoded.TaintState)
	}

	// Verify live Subscribe delivery over IPC transport.
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := newAuditMockServer(ln)
	go srv.serve()
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	events, errs, err := client.Subscribe(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	// Wait briefly to ensure server registered the subscriber before broadcasting.
	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.mu.Lock()
		subCount := len(srv.subs)
		srv.mu.Unlock()
		if subCount == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for server to register subscriber")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := srv.broadcast(ev); err != nil {
		t.Fatalf("broadcast: %v", err)
	}

	select {
	case got, ok := <-events:
		if !ok {
			t.Fatal("events channel closed unexpectedly")
		}
		if got.Event != EventTaintUpdated || got.SessionID != ev.SessionID || got.TaintState == nil {
			t.Fatalf("unexpected subscribed event: %+v", got)
		}
		if got.TaintState.TaintEpoch != 7 || got.TaintState.TaintFlags != 3 {
			t.Fatalf("unexpected subscribed taint_state: %+v", got.TaintState)
		}
	case subErr := <-errs:
		t.Fatalf("unexpected subscribe error: %v", subErr)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EventTaintUpdated")
	}
}

// Compile-time check that net.Conn is compatible with writeJSONLine helper.
var _ = net.Conn(nil)
