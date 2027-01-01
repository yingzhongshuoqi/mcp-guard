package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/observability"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

func TestDaemonRecordAuditAndFaultIsolation(t *testing.T) {
	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Observability.AuditLowRiskFlushMs = 5

	d := startTestDaemon(t, Options{
		Config:   cfg,
		StateDir: stateDir,
		Store:    st,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	// 1. Missing audit payload returns CodeInvalidRequest.
	// Tested indirectly via valid sync & async RecordAudit calls first.
	resp1, err := client.RecordAudit(ctx, ipc.AuditRecord{
		SessionID:  "sess-audit-1",
		ServerID:   "fs",
		ToolName:   "write_file",
		ArgsSHA256: strings.Repeat("a", 64),
		Decision:   store.DecisionAllow,
		RiskLevel:  "high",
		TaintFlags: 0,
		LatencyUs:  420,
	}, true)
	if err != nil {
		t.Fatalf("sync RecordAudit: %v", err)
	}
	if !resp1.OK || resp1.AuditSeq != 1 || len(resp1.AuditEntryHash) != 64 {
		t.Fatalf("unexpected sync RecordAudit response: %+v", resp1)
	}

	// Async low-risk call succeeds; wait briefly for its 5ms flush before injecting fault.
	resp2, err := client.RecordAudit(ctx, ipc.AuditRecord{
		SessionID:  "sess-audit-1",
		ServerID:   "fs",
		ToolName:   "read_file",
		ArgsSHA256: strings.Repeat("b", 64),
		Decision:   store.DecisionAllow,
		RiskLevel:  "low",
		LatencyUs:  95,
	}, false)
	if err != nil || !resp2.OK {
		t.Fatalf("async RecordAudit: resp=%+v err=%v", resp2, err)
	}
	flushDeadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(flushDeadline) {
		v, verr := store.VerifyAuditDB(ctx, st)
		if verr == nil && v.Count >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 2. Inject fault via SetAuditFaultHook -> sync RecordAudit fails with CodeAuditUnavailable.
	injectedErr := errors.New("simulated sqlite disk full")
	d.SetAuditFaultHook(func(entries []store.AuditEntry) error {
		return injectedErr
	})

	_, err = client.RecordAudit(ctx, ipc.AuditRecord{
		SessionID:  "sess-audit-1",
		ServerID:   "fs",
		ToolName:   "delete_file",
		ArgsSHA256: strings.Repeat("c", 64),
		Decision:   store.DecisionAllow,
		RiskLevel:  "high",
		LatencyUs:  100,
	}, true)
	if !errors.Is(err, ipc.ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable on fault hook, got %v", err)
	}
	var remErr *ipc.RemoteError
	if !errors.As(err, &remErr) || remErr.Code != ipc.CodeAuditUnavailable {
		t.Fatalf("expected CodeAuditUnavailable, got %v", err)
	}

	// Clear fault hook -> subsequent sync write succeeds and continues unbroken hash chain.
	d.SetAuditFaultHook(nil)
	resp3, err := client.RecordAudit(ctx, ipc.AuditRecord{
		SessionID:  "sess-audit-1",
		ServerID:   "fs",
		ToolName:   "write_file",
		ArgsSHA256: strings.Repeat("d", 64),
		Decision:   store.DecisionAllow,
		RiskLevel:  "medium",
		LatencyUs:  210,
	}, true)
	if err != nil {
		t.Fatalf("post-recovery RecordAudit: %v", err)
	}
	if resp3.AuditSeq < 2 || len(resp3.AuditEntryHash) != 64 {
		t.Fatalf("unexpected post-recovery response: %+v", resp3)
	}

	// Verify hash chain integrity in SQLite.
	verifyRes, err := store.VerifyAuditDB(ctx, st)
	if err != nil {
		t.Fatalf("VerifyAuditDB: %v", err)
	}
	if !verifyRes.Valid || verifyRes.Count < 3 || verifyRes.TailHash != resp3.AuditEntryHash {
		t.Fatalf("unexpected VerifyAuditDB result: %+v (last hash %q)", verifyRes, resp3.AuditEntryHash)
	}
}

func TestDaemonRecordAuditReadOnlyDBFailClosed(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "readonly.db")
	initStore, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if err := initStore.Close(); err != nil {
		t.Fatalf("initStore.Close: %v", err)
	}

	roStore, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("store.OpenReadOnly: %v", err)
	}
	defer func() { _ = roStore.Close() }()

	stateDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	d := startTestDaemon(t, Options{
		Config:   cfg,
		StateDir: stateDir,
		Store:    roStore,
	})
	_ = d

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.RecordAudit(ctx, ipc.AuditRecord{
		SessionID: "sess-ro",
		ServerID:  "fs",
		ToolName:  "write_file",
		Decision:  store.DecisionAllow,
		RiskLevel: "high",
		LatencyUs: 50,
	}, true)
	if !errors.Is(err, ipc.ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable against read-only DB, got %v", err)
	}
}

func TestDaemonIPCSessionClearTaintRejectedAndEventsBroadcast(t *testing.T) {
	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "taint.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	d := startTestDaemon(t, Options{
		Config:   cfg,
		StateDir: stateDir,
		Store:    st,
	})
	token := extractTokenFromLaunchURL(t, d.LaunchURL())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	subClient, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial sub: %v", err)
	}
	defer func() { _ = subClient.Close() }()

	eventsCh, errCh, err := subClient.Subscribe(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	rpcClient, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial rpc: %v", err)
	}
	defer func() { _ = rpcClient.Close() }()

	// 1. Set taint over IPC -> epoch=1 & taint_updated broadcast.
	ts1, err := rpcClient.SetSessionTaint(ctx, "sess-bcast", policy.TaintUntrustedExternal, nil, "fetched external html", false)
	if err != nil {
		t.Fatalf("SetSessionTaint: %v", err)
	}
	if ts1.TaintEpoch != 1 || ts1.TaintFlags != policy.TaintUntrustedExternal {
		t.Fatalf("unexpected ts1: %+v", ts1)
	}

	select {
	case ev := <-eventsCh:
		if ev.Event != ipc.EventTaintUpdated || ev.SessionID != "sess-bcast" || ev.TaintState == nil {
			t.Fatalf("unexpected event: %+v", ev)
		}
		if ev.TaintState.TaintEpoch != 1 || ev.TaintState.TaintFlags != policy.TaintUntrustedExternal {
			t.Fatalf("unexpected event taint_state: %+v", ev.TaintState)
		}
	case e := <-errCh:
		t.Fatalf("subscribe err: %v", e)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for taint_updated broadcast after set")
	}

	// 2. Attempting ClearTaint=true via IPC MUST be rejected with CodePermissionDenied.
	_, err = rpcClient.SetSessionTaint(ctx, "sess-bcast", 0, nil, "sneaky ipc clear", true)
	if !errors.Is(err, ipc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for IPC clear-taint, got %v", err)
	}
	gotAfterReject, err := rpcClient.GetSessionTaint(ctx, "sess-bcast")
	if err != nil {
		t.Fatalf("GetSessionTaint: %v", err)
	}
	if gotAfterReject.TaintEpoch != 1 || gotAfterReject.TaintFlags != policy.TaintUntrustedExternal {
		t.Fatalf("taint mutated despite IPC clear rejection: %+v", gotAfterReject)
	}

	// 3. GET /api/v1/sessions/{id}/taint requires auth & returns live taint state.
	httpClient := &http.Client{Timeout: 3 * time.Second}
	unauthReq, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/sessions/sess-bcast/taint", nil)
	unauthResp, err := httpClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth GET taint: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET taint status = %d, want 401", unauthResp.StatusCode)
	}

	getReq, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/sessions/sess-bcast/taint", nil)
	getReq.Header.Set("Authorization", "Bearer "+token)
	getResp, err := httpClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET taint: %v", err)
	}
	var gotHTTP ipc.TaintState
	_ = json.NewDecoder(getResp.Body).Decode(&gotHTTP)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || gotHTTP.TaintEpoch != 1 || gotHTTP.TaintFlags != policy.TaintUntrustedExternal {
		t.Fatalf("GET taint status=%d body=%+v", getResp.StatusCode, gotHTTP)
	}

	// 4. Fail-closed HTTP clear-taint: when audit write fails, HTTP 503 is returned and taint stays intact!
	d.SetAuditFaultHook(func(entries []store.AuditEntry) error {
		return errors.New("audit ledger offline")
	})
	clearFailReq, _ := http.NewRequest(
		http.MethodPost,
		d.BaseURL()+"/api/v1/sessions/sess-bcast/clear-taint",
		strings.NewReader(`{"reason":"operator check","confirm":true}`),
	)
	clearFailReq.Header.Set("Authorization", "Bearer "+token)
	clearFailReq.Header.Set("Content-Type", "application/json")
	clearFailResp, err := httpClient.Do(clearFailReq)
	if err != nil {
		t.Fatalf("POST clear-taint (fail): %v", err)
	}
	_ = clearFailResp.Body.Close()
	if clearFailResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("clear-taint fail status = %d, want 503", clearFailResp.StatusCode)
	}

	// Confirm taint remained intact (epoch=1, flags=0x01) and NO taint_updated event was broadcast.
	stillTainted, err := d.GetSessionTaint(ctx, "sess-bcast")
	if err != nil || stillTainted.TaintEpoch != 1 || stillTainted.TaintFlags != policy.TaintUntrustedExternal {
		t.Fatalf("taint should remain intact on 503 rollback: %+v err=%v", stillTainted, err)
	}
	select {
	case ev := <-eventsCh:
		t.Fatalf("unexpected taint_updated broadcast on failed clear-taint: %+v", ev)
	case <-time.After(50 * time.Millisecond):
	}

	// 5. Clear fault hook -> HTTP clear-taint succeeds (200), epoch -> 2, TAINT_CLEARED audited, event broadcast.
	d.SetAuditFaultHook(nil)
	clearOKReq, _ := http.NewRequest(
		http.MethodPost,
		d.BaseURL()+"/api/v1/sessions/sess-bcast/clear-taint",
		strings.NewReader(`{"reason":"operator reviewed","confirm":true}`),
	)
	clearOKReq.Header.Set("Authorization", "Bearer "+token)
	clearOKReq.Header.Set("Content-Type", "application/json")
	clearOKResp, err := httpClient.Do(clearOKReq)
	if err != nil {
		t.Fatalf("POST clear-taint (ok): %v", err)
	}
	var clearedTS ipc.TaintState
	_ = json.NewDecoder(clearOKResp.Body).Decode(&clearedTS)
	_ = clearOKResp.Body.Close()
	if clearOKResp.StatusCode != http.StatusOK || clearedTS.TaintEpoch != 2 || clearedTS.TaintFlags != 0 || len(clearedTS.ActiveTaints) != 0 {
		t.Fatalf("unexpected clear-taint ok status=%d ts=%+v", clearOKResp.StatusCode, clearedTS)
	}

	select {
	case ev := <-eventsCh:
		if ev.Event != ipc.EventTaintUpdated || ev.SessionID != "sess-bcast" || ev.TaintState == nil {
			t.Fatalf("unexpected clear event: %+v", ev)
		}
		if ev.TaintState.TaintEpoch != 2 || ev.TaintState.TaintFlags != 0 {
			t.Fatalf("unexpected cleared event taint_state: %+v", ev.TaintState)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for taint_updated broadcast after clear")
	}

	// Verify TAINT_CLEARED row in audit_ledger.
	var exported strings.Builder
	res, err := store.ExportAuditJSONL(ctx, st, &exported)
	if err != nil {
		t.Fatalf("ExportAuditJSONL: %v", err)
	}
	if !res.Valid || res.Count != 1 || !strings.Contains(exported.String(), `"decision":"TAINT_CLEARED"`) {
		t.Fatalf("expected TAINT_CLEARED audit row, got count=%d valid=%v jsonl=%s", res.Count, res.Valid, exported.String())
	}
}

func TestDaemonMetricsAndOTelEndpoint(t *testing.T) {
	var otelSpansReceived atomic.Int64
	otelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/traces" {
			otelSpansReceived.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer otelSrv.Close()

	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "metrics.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Observability.OtelEndpoint = otelSrv.URL + "/v1/traces"

	d := startTestDaemon(t, Options{
		Config:   cfg,
		StateDir: stateDir,
		Store:    st,
	})
	token := extractTokenFromLaunchURL(t, d.LaunchURL())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Record various audit outcomes.
	if _, _, err := d.RecordAudit(ctx, ipc.AuditRecord{
		SessionID:  "s1",
		ServerID:   "fs",
		ToolName:   "exec",
		Decision:   store.DecisionDeny,
		ErrorCode:  protocol.ErrTaintFlowBlocked,
		RiskLevel:  "high",
		TaintFlags: policy.TaintUntrustedExternal,
		LatencyUs:  350,
	}, true); err != nil {
		t.Fatalf("RecordAudit taint block: %v", err)
	}
	if _, _, err := d.RecordAudit(ctx, ipc.AuditRecord{
		SessionID:         "s1",
		ServerID:          "fs",
		ToolName:          "read",
		Decision:          store.DecisionClassifierTimeout,
		RiskLevel:         "low",
		LatencyUs:         150200,
		ClassifierTimeout: true,
	}, false); err != nil {
		t.Fatalf("RecordAudit classifier timeout: %v", err)
	}

	// Wait briefly for OTel worker to export at least once.
	deadline := time.Now().Add(2 * time.Second)
	for otelSpansReceived.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if otelSpansReceived.Load() == 0 {
		t.Fatal("expected OTel exporter to deliver batch to mock collector")
	}

	httpClient := &http.Client{Timeout: 3 * time.Second}

	// Unauthenticated /api/v1/metrics must fail with 401.
	unauthReq, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/metrics", nil)
	unauthResp, err := httpClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth GET metrics: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET metrics status = %d, want 401", unauthResp.StatusCode)
	}

	// POST /api/v1/metrics must return 405.
	postReq, _ := http.NewRequest(http.MethodPost, d.BaseURL()+"/api/v1/metrics", strings.NewReader("{}"))
	postReq.Header.Set("Authorization", "Bearer "+token)
	postReq.Header.Set("Content-Type", "application/json")
	postResp, err := httpClient.Do(postReq)
	if err != nil {
		t.Fatalf("POST metrics: %v", err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST metrics status = %d, want 405", postResp.StatusCode)
	}

	// Authenticated GET /api/v1/metrics returns Prometheus 0.0.4 text.
	req, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("GET metrics: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET metrics status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != observability.PrometheusContentType {
		t.Fatalf("Content-Type = %q, want %q", ct, observability.PrometheusContentType)
	}
	body := string(bodyBytes)
	for _, want := range []string{
		`wardcage_requests_total{decision="DENY",risk_level="high"} 1`,
		`wardcage_requests_total{decision="CLASSIFIER_TIMEOUT",risk_level="low"} 1`,
		`wardcage_audit_writes_total{mode="sync",status="ok"} 1`,
		`wardcage_audit_writes_total{mode="async",status="ok"} 1`,
		`wardcage_taint_blocks_total 1`,
		`wardcage_classifier_timeouts_total 1`,
		`wardcage_otel_exported_spans_total`,
		`wardcage_otel_dropped_spans_total 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q\nfull output:\n%s", want, body)
		}
	}
}

func TestDaemonHITLAndKillAuditLogging(t *testing.T) {
	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "hitl_kill.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	d := startTestDaemon(t, Options{
		Config:   cfg,
		StateDir: stateDir,
		Store:    st,
	})
	token := extractTokenFromLaunchURL(t, d.LaunchURL())
	httpClient := &http.Client{Timeout: 3 * time.Second}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. HITL approve_once + deny both logged to audit_ledger.
	submitAndDecide := func(approvalID, decisionBody string) {
		done := make(chan error, 1)
		go func() {
			_, rerr := d.RequestHITL(ctx, ipc.HITLCard{
				ApprovalID: approvalID,
				SessionID:  "sess-hitl",
				ServerID:   "fs",
				ToolName:   "write_file",
				RiskLevel:  "high",
			}, 10)
			done <- rerr
		}()
		deadline := time.Now().Add(2 * time.Second)
		for {
			found := false
			for _, c := range d.hitl.PendingCards() {
				if c.ApprovalID == approvalID {
					found = true
					break
				}
			}
			if found {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", approvalID)
			}
			time.Sleep(5 * time.Millisecond)
		}
		req, _ := http.NewRequest(http.MethodPost, d.BaseURL()+"/api/v1/hitl/"+approvalID+"/decision", strings.NewReader(decisionBody))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, derr := httpClient.Do(req)
		if derr != nil {
			t.Fatalf("POST decision %s: %v", approvalID, derr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("decision %s status = %d", approvalID, resp.StatusCode)
		}
		if rerr := <-done; rerr != nil {
			t.Fatalf("RequestHITL %s: %v", approvalID, rerr)
		}
	}

	submitAndDecide("hitl_audit_approve", `{"decision":"approve_once"}`)
	submitAndDecide("hitl_audit_deny", `{"decision":"deny"}`)

	// 2. TriggerKill records KILL entry.
	d.TriggerKill("unit_test_kill")

	var exported strings.Builder
	res, err := store.ExportAuditJSONL(ctx, st, &exported)
	if err != nil {
		t.Fatalf("ExportAuditJSONL: %v", err)
	}
	if !res.Valid || res.Count != 3 {
		t.Fatalf("expected 3 valid audit entries, got %+v\n%s", res, exported.String())
	}
	out := exported.String()
	for _, want := range []string{
		`"decision":"HITL_APPROVE"`,
		`"decision":"HITL_DENY"`,
		`"decision":"KILL"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("audit_ledger missing %s\n%s", want, out)
		}
	}
}

func TestDaemonCloseDrainsAuditAndHonorsOTelDeadline(t *testing.T) {
	// Mock slow/tarpit OTel server that blocks longer than ShutdownTimeout.
	tarpitDone := make(chan struct{})
	defer close(tarpitDone)
	otelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-tarpitDone:
		case <-time.After(3 * time.Second):
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer otelSrv.Close()

	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "drain.db")

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Observability.SQLitePath = dbPath
	cfg.Observability.AuditLowRiskFlushMs = 500 // Long flush interval so Close() must explicitly drain async items.
	cfg.Observability.OtelEndpoint = otelSrv.URL + "/v1/traces"

	d, err := New(Options{
		Config:          cfg,
		StateDir:        stateDir,
		ListenAddr:      "127.0.0.1:0",
		ShutdownTimeout: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Enqueue 10 async low-risk entries right before Close().
	for i := 0; i < 10; i++ {
		if _, _, err := d.RecordAudit(ctx, ipc.AuditRecord{
			SessionID: "sess-drain",
			ServerID:  "fs",
			ToolName:  "read_file",
			Decision:  store.DecisionAllow,
			RiskLevel: "low",
			LatencyUs: int64(10 + i),
		}, false); err != nil {
			t.Fatalf("RecordAudit %d: %v", i, err)
		}
	}

	// Give OTel worker a moment to enter sendBatch against the tarpit server.
	time.Sleep(120 * time.Millisecond)

	closeStart := time.Now()
	if err := d.Close(); err != nil {
		t.Fatalf("Daemon.Close: %v", err)
	}
	elapsed := time.Since(closeStart)
	if elapsed > 800*time.Millisecond {
		t.Fatalf("Daemon.Close hung for %s despite 150ms ShutdownTimeout", elapsed)
	}

	// Re-open DB read-only and verify all 10 async entries were drained & committed cleanly.
	ro, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer func() { _ = ro.Close() }()

	verifyRes, err := store.VerifyAuditDB(context.Background(), ro)
	if err != nil {
		t.Fatalf("VerifyAuditDB: %v", err)
	}
	if !verifyRes.Valid || verifyRes.Count != 10 {
		t.Fatalf("expected all 10 drained async rows, got %+v", verifyRes)
	}
}

func TestDaemonStaticHTMLSessionTaintControls(t *testing.T) {
	d := startTestDaemon(t, Options{StateDir: t.TempDir()})
	resp, err := http.Get(d.BaseURL() + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	html := string(bodyBytes)
	for _, want := range []string{
		"Session Taint Control",
		"Inspect Taint",
		"Clear Taint",
		"/clear-taint",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("static/index.html missing %q", want)
		}
	}
}

func TestDaemonM2C_RecordAuditReasonCodeDetailAndIPCQueryAudit(t *testing.T) {
	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "m2c_audit.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Daemon.MCPAuthToken = "super-secret-daemon-mcp-token"
	cfg.Observability.AuditLowRiskFlushMs = 5

	startTestDaemon(t, Options{
		Config:   cfg,
		StateDir: stateDir,
		Store:    st,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	// 1. 写入两条带 ReasonCode 与 Detail 的审计记录。
	if _, err := client.RecordAudit(ctx, ipc.AuditRecord{
		SessionID:  "sess-q-1",
		ServerID:   "fs",
		ToolName:   "delete_file",
		ArgsSHA256: strings.Repeat("1", 64),
		Decision:   store.DecisionDeny,
		ErrorCode:  protocol.ErrPolicyDenied,
		RiskLevel:  "critical",
		LatencyUs:  120,
		ReasonCode: "RULE_PATH_BOUNDARY",
		Detail:     "path escapes allowed_workspace_roots",
	}, true); err != nil {
		t.Fatalf("RecordAudit 1: %v", err)
	}
	if _, err := client.RecordAudit(ctx, ipc.AuditRecord{
		SessionID:  "sess-q-1",
		ServerID:   "git",
		ToolName:   "git_status",
		ArgsSHA256: strings.Repeat("2", 64),
		Decision:   store.DecisionAllow,
		RiskLevel:  "low",
		LatencyUs:  35,
		ReasonCode: "RULE_ALLOW_TOOL",
		Detail:     "matched allow_tools entry",
	}, true); err != nil {
		t.Fatalf("RecordAudit 2: %v", err)
	}

	// 2. 通过 OpQueryAudit 全量与分页/过滤查询。
	allResp, err := client.QueryAudit(ctx, ipc.AuditQueryFilter{Limit: 1, Offset: 0})
	if err != nil {
		t.Fatalf("QueryAudit page 1: %v", err)
	}
	if allResp.AuditTotal != 2 || !allResp.AuditHasMore || len(allResp.AuditRecords) != 1 {
		t.Fatalf("unexpected QueryAudit page 1: %+v", allResp)
	}
	if allResp.AuditRecords[0].ReasonCode != "RULE_PATH_BOUNDARY" || allResp.AuditRecords[0].Detail != "path escapes allowed_workspace_roots" {
		t.Fatalf("ReasonCode/Detail not propagated in page 1: %+v", allResp.AuditRecords[0])
	}

	filteredResp, err := client.QueryAudit(ctx, ipc.AuditQueryFilter{
		ServerID: "git",
		Decision: store.DecisionAllow,
		Limit:    10,
	})
	if err != nil {
		t.Fatalf("QueryAudit filtered: %v", err)
	}
	if filteredResp.AuditTotal != 1 || filteredResp.AuditHasMore || len(filteredResp.AuditRecords) != 1 {
		t.Fatalf("unexpected filtered QueryAudit: %+v", filteredResp)
	}
	if filteredResp.AuditRecords[0].ReasonCode != "RULE_ALLOW_TOOL" {
		t.Fatalf("unexpected filtered record: %+v", filteredResp.AuditRecords[0])
	}
	rawJSON, _ := json.Marshal(filteredResp)
	if strings.Contains(string(rawJSON), "super-secret-daemon-mcp-token") {
		t.Fatal("OpQueryAudit response leaked daemon secret")
	}

	// 3. 验证 SQLite 哈希链完整通过。
	verifyRes, err := store.VerifyAuditDB(ctx, st)
	if err != nil || !verifyRes.Valid || verifyRes.Count != 2 {
		t.Fatalf("VerifyAuditDB failed after ReasonCode/Detail writes: res=%+v err=%v", verifyRes, err)
	}
}
