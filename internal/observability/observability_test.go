package observability

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

func TestTraceAndSpanIDHelpers(t *testing.T) {
	tid1 := NewTraceID()
	tid2 := NewTraceID()
	if !isValidLowerHexID(tid1, 32) || !isValidLowerHexID(tid2, 32) {
		t.Fatalf("invalid generated trace IDs: %q, %q", tid1, tid2)
	}
	if tid1 == tid2 {
		t.Fatalf("expected distinct trace IDs, got %q", tid1)
	}

	sid1 := NewSpanID()
	sid2 := NewSpanID()
	if !isValidLowerHexID(sid1, 16) || !isValidLowerHexID(sid2, 16) {
		t.Fatalf("invalid generated span IDs: %q, %q", sid1, sid2)
	}
	if sid1 == sid2 {
		t.Fatalf("expected distinct span IDs, got %q", sid1)
	}

	validTrace := "0123456789abcdef0123456789abcdef"
	validSpan := "0123456789abcdef"
	gotT, gotS := NormalizeTraceAndSpan(validTrace, validSpan)
	if gotT != validTrace || gotS != validSpan {
		t.Fatalf("expected valid IDs preserved, got (%q, %q)", gotT, gotS)
	}

	badTraces := []string{
		"",
		strings.Repeat("0", 32),
		strings.ToUpper(validTrace),
		"0123456789abcdef",
		"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
	}
	for _, bt := range badTraces {
		nt, ns := NormalizeTraceAndSpan(bt, "")
		if !isValidLowerHexID(nt, 32) || nt == bt {
			t.Fatalf("expected fresh valid trace ID for %q, got %q", bt, nt)
		}
		if !isValidLowerHexID(ns, 16) {
			t.Fatalf("expected fresh valid span ID, got %q", ns)
		}
	}

	badSpans := []string{
		"",
		strings.Repeat("0", 16),
		strings.ToUpper(validSpan),
		"01234567",
		"gggggggggggggggg",
	}
	for _, bs := range badSpans {
		nt, ns := NormalizeTraceAndSpan(validTrace, bs)
		if nt != validTrace {
			t.Fatalf("expected valid trace preserved, got %q", nt)
		}
		if !isValidLowerHexID(ns, 16) || ns == bs {
			t.Fatalf("expected fresh valid span ID for %q, got %q", bs, ns)
		}
	}
}

func TestMetricsConcurrencyAndPrometheus004(t *testing.T) {
	m := NewMetrics()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				m.IncRequest("ALLOW", "low")
				if id%2 == 0 {
					m.IncRequest("DENY", "high")
					m.IncAuditWrite("sync", "ok")
				} else {
					m.IncAuditWrite("async", "ok")
				}
				m.AddOtelExported(2)
				m.AddOtelDropped(1)
				m.IncOtelExportError()
				m.IncTaintBlock()
				m.IncClassifierTimeout()
			}
		}(g)
	}
	wg.Wait()

	// Special characters for Prometheus 0.0.4 label escaping verification.
	m.IncRequest(`DENY"quote\slash`+"\nline", "critical")
	m.IncAuditWrite("sync", "error")

	snap := m.Snapshot()
	if got := snap.Requests[RequestMetricKey{Decision: "ALLOW", RiskLevel: "low"}]; got != 400 {
		t.Fatalf("ALLOW/low = %d, want 400", got)
	}
	if got := snap.Requests[RequestMetricKey{Decision: "DENY", RiskLevel: "high"}]; got != 200 {
		t.Fatalf("DENY/high = %d, want 200", got)
	}
	if got := snap.AuditWrites[AuditWriteMetricKey{Mode: "sync", Status: "ok"}]; got != 200 {
		t.Fatalf("sync/ok = %d, want 200", got)
	}
	if got := snap.AuditWrites[AuditWriteMetricKey{Mode: "async", Status: "ok"}]; got != 200 {
		t.Fatalf("async/ok = %d, want 200", got)
	}
	if snap.OtelExportedSpans != 800 || snap.OtelDroppedSpans != 400 ||
		snap.OtelExportErrors != 400 || snap.TaintBlocks != 400 || snap.ClassifierTimeouts != 400 {
		t.Fatalf("unexpected scalar snapshot: %+v", snap)
	}

	out1 := m.RenderPrometheus()
	out2 := m.RenderPrometheus()
	if out1 != out2 {
		t.Fatalf("RenderPrometheus must be deterministic across calls")
	}

	requiredSnippets := []string{
		"# HELP wardcage_requests_total",
		"# TYPE wardcage_requests_total counter",
		`wardcage_requests_total{decision="ALLOW",risk_level="low"} 400`,
		`wardcage_requests_total{decision="DENY",risk_level="high"} 200`,
		`wardcage_requests_total{decision="DENY\"quote\\slash\nline",risk_level="critical"} 1`,
		"# TYPE wardcage_audit_writes_total counter",
		`wardcage_audit_writes_total{mode="async",status="ok"} 200`,
		`wardcage_audit_writes_total{mode="sync",status="error"} 1`,
		`wardcage_audit_writes_total{mode="sync",status="ok"} 200`,
		"wardcage_otel_exported_spans_total 800",
		"wardcage_otel_dropped_spans_total 400",
		"wardcage_otel_export_errors_total 400",
		"wardcage_taint_blocks_total 400",
		"wardcage_classifier_timeouts_total 400",
	}
	for _, want := range requiredSnippets {
		if !strings.Contains(out1, want) {
			t.Fatalf("Prometheus output missing %q\nOutput:\n%s", want, out1)
		}
	}

	// Verify sorted label series order.
	idxAllow := strings.Index(out1, `decision="ALLOW"`)
	idxDeny := strings.Index(out1, `decision="DENY",`)
	if idxAllow < 0 || idxDeny < 0 || idxAllow >= idxDeny {
		t.Fatalf("expected sorted requests series (ALLOW before DENY), out:\n%s", out1)
	}
}

func TestOTLPExporter_RingBufferCapAndClamping(t *testing.T) {
	expDefault := NewOTLPExporter(OTLPOptions{})
	defer func() { _ = expDefault.Close(context.Background()) }()
	if expDefault.RingCapBytes() != DefaultRingBufferBytes {
		t.Fatalf("default RingCapBytes = %d, want %d", expDefault.RingCapBytes(), DefaultRingBufferBytes)
	}
	if expDefault.Enqueue(OtelSpan{ToolName: "noop"}) {
		t.Fatalf("expected Enqueue=false when Endpoint is empty")
	}

	expClamped := NewOTLPExporter(OTLPOptions{
		RingBufferBytes: 16 * 1024 * 1024,
	})
	defer func() { _ = expClamped.Close(context.Background()) }()
	if expClamped.RingCapBytes() != MaxRingBufferBytes {
		t.Fatalf("clamped RingCapBytes = %d, want %d", expClamped.RingCapBytes(), MaxRingBufferBytes)
	}
}

func TestOTLPExporter_RingBufferOverflowBounded(t *testing.T) {
	m := NewMetrics()
	// Slow/failing RoundTripper so queued spans stay in the ring buffer while testing overflow.
	blockCh := make(chan struct{})
	defer close(blockCh)
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			select {
			case <-blockCh:
			case <-req.Context().Done():
			}
			return nil, errors.New("collector down")
		}),
	}

	exp := NewOTLPExporter(OTLPOptions{
		Endpoint:        "http://127.0.0.1:14318/v1/traces",
		RingBufferBytes: 4096,
		Metrics:         m,
		HTTPClient:      client,
		FlushInterval:   50 * time.Millisecond,
		MaxBatchSize:    16,
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_ = exp.Close(ctx)
	}()

	// Single span exceeding RingCapBytes must be dropped immediately without displacing existing state.
	oversized := OtelSpan{
		Name:     "oversized",
		ToolName: strings.Repeat("x", 5000),
	}
	if exp.Enqueue(oversized) {
		t.Fatalf("expected oversized span Enqueue to return false")
	}
	if m.Snapshot().OtelDroppedSpans != 1 {
		t.Fatalf("expected 1 dropped span for oversized span, got %d", m.Snapshot().OtelDroppedSpans)
	}

	// Flood 100 normal spans into 4 KiB buffer; oldest must be evicted and RingUsedBytes <= RingCapBytes ALWAYS.
	for i := 0; i < 100; i++ {
		ok := exp.Enqueue(OtelSpan{
			Name:              "wardcage.tool_call",
			StartTimeUnixNano: int64(1000 + i),
			EndTimeUnixNano:   int64(2000 + i),
			OperationName:     "execute_tool",
			ToolName:          "read_file_" + strings.Repeat("a", 64),
			ToolCallID:        "call-123",
			Decision:          "ALLOW",
			ServerID:          "fs",
			SessionID:         "sess-1",
		})
		if !ok {
			t.Fatalf("expected Enqueue=true for bounded span at i=%d", i)
		}
		if used := exp.RingUsedBytes(); used > exp.RingCapBytes() {
			t.Fatalf("ring buffer exceeded cap: used=%d cap=%d", used, exp.RingCapBytes())
		}
	}

	snap := m.Snapshot()
	if snap.OtelDroppedSpans <= 1 {
		t.Fatalf("expected evicted spans > 1 on 4 KiB ring overflow, got %d", snap.OtelDroppedSpans)
	}
}

func TestOTLPExporter_CollectorDownNonBlockingAndRecovery(t *testing.T) {
	// Reserve an ephemeral localhost port and close it immediately to simulate collector down.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	m := NewMetrics()
	exp := NewOTLPExporter(OTLPOptions{
		Endpoint:        "http://" + addr + "/v1/traces",
		RingBufferBytes: 128 * 1024, // 128 KiB to trigger overflow under 1,000 spans
		Metrics:         m,
		FlushInterval:   15 * time.Millisecond,
		MaxBatchSize:    64,
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = exp.Close(ctx)
	}()

	// Enqueue 1,000 spans concurrently while collector is down -> must be fast & non-blocking.
	start := time.Now()
	var wg sync.WaitGroup
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				exp.Enqueue(OtelSpan{
					StartTimeUnixNano: time.Now().UnixNano(),
					EndTimeUnixNano:   time.Now().UnixNano() + 1000,
					OperationName:     "execute_tool",
					ToolName:          "search_docs",
					ToolCallID:        "req-1",
					Decision:          "ALLOW",
					ServerID:          "docs",
					SessionID:         "sess-down",
				})
			}
		}(g)
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("1,000 concurrent Enqueue calls took too long while collector down: %v", elapsed)
	}
	if exp.RingUsedBytes() > exp.RingCapBytes() {
		t.Fatalf("RingUsedBytes %d exceeded RingCapBytes %d", exp.RingUsedBytes(), exp.RingCapBytes())
	}

	// Wait briefly to observe at least one export error and dropped spans from ring overflow.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := m.Snapshot()
		if snap.OtelExportErrors > 0 && snap.OtelDroppedSpans > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	snapDown := m.Snapshot()
	if snapDown.OtelExportErrors == 0 {
		t.Fatalf("expected OtelExportErrors > 0 while collector unreachable")
	}
	if snapDown.OtelDroppedSpans == 0 {
		t.Fatalf("expected OtelDroppedSpans > 0 when 1,000 spans overflow 128 KiB buffer")
	}

	// Now start Mock OTLP Collector on the previously closed address!
	var receivedSpans atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/traces", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req otlpExportTraceServiceRequest
		if err := json.Unmarshal(body, &req); err == nil {
			for _, rs := range req.ResourceSpans {
				for _, ss := range rs.ScopeSpans {
					receivedSpans.Add(int64(len(ss.Spans)))
				}
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	recoveryLn, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("re-listen %s: %v", addr, err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(recoveryLn) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	// Enqueue new spans after recovery and wait up to 3s (accounting for <=1s backoff).
	for i := 0; i < 10; i++ {
		exp.Enqueue(OtelSpan{
			StartTimeUnixNano: time.Now().UnixNano(),
			EndTimeUnixNano:   time.Now().UnixNano() + 500,
			OperationName:     "execute_tool",
			ToolName:          "recovered_tool",
			ToolCallID:        "rec-1",
			Decision:          "ALLOW",
			ServerID:          "docs",
			SessionID:         "sess-up",
		})
	}

	recoverDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(recoverDeadline) {
		if m.Snapshot().OtelExportedSpans > 0 && receivedSpans.Load() > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if m.Snapshot().OtelExportedSpans == 0 || receivedSpans.Load() == 0 {
		t.Fatalf("expected recovered collector to receive spans; exported=%d received=%d",
			m.Snapshot().OtelExportedSpans, receivedSpans.Load())
	}
}

func TestOTLPExporter_JSONSchemaAndGenAIAttributes(t *testing.T) {
	var (
		mu          sync.Mutex
		gotBody     []byte
		gotCT       string
		gotMethod   string
		gotReceived = make(chan struct{}, 1)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBody = b
		gotCT = r.Header.Get("Content-Type")
		gotMethod = r.Method
		mu.Unlock()
		select {
		case gotReceived <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	m := NewMetrics()
	exp := NewOTLPExporter(OTLPOptions{
		Endpoint:      srv.URL + "/v1/traces",
		Metrics:       m,
		FlushInterval: 10 * time.Millisecond,
		MaxBatchSize:  10,
	})

	traceID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	spanID := "bbbbbbbbbbbbbbbb"
	parentID := "cccccccccccccccc"
	exp.Enqueue(OtelSpan{
		TraceID:           traceID,
		SpanID:            spanID,
		ParentSpanID:      parentID,
		Name:              "wardcage.tools_call",
		StartTimeUnixNano: 1700000000000000123,
		EndTimeUnixNano:   1700000000001500456,
		OperationName:     "execute_tool",
		ToolName:          "write_file",
		ToolCallID:        "jsonrpc-42",
		Decision:          "CLASSIFIER_TIMEOUT",
		TaintFlags:        3,
		OverheadMs:        1.5,
		ClassifierTimeout: true,
		ErrorCode:         -32016,
		ServerID:          "fs",
		SessionID:         "sess-xyz",
		EntryHash:         "deadbeefcafe",
	})

	select {
	case <-gotReceived:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for OTLP HTTP request")
	}
	if err := exp.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}

	mu.Lock()
	body := gotBody
	ct := gotCT
	method := gotMethod
	mu.Unlock()

	if method != http.MethodPost {
		t.Fatalf("HTTP method = %q, want POST", method)
	}
	if !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}

	var parsed otlpExportTraceServiceRequest
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("unmarshal OTLP JSON: %v\nbody: %s", err, string(body))
	}
	if len(parsed.ResourceSpans) != 1 || len(parsed.ResourceSpans[0].ScopeSpans) != 1 ||
		len(parsed.ResourceSpans[0].ScopeSpans[0].Spans) != 1 {
		t.Fatalf("unexpected OTLP envelope shape: %+v", parsed)
	}

	resAttrs := parsed.ResourceSpans[0].Resource.Attributes
	if len(resAttrs) == 0 || resAttrs[0].Key != "service.name" || resAttrs[0].Value.StringValue == nil || *resAttrs[0].Value.StringValue != "wardcage" {
		t.Fatalf("unexpected resource attributes: %+v", resAttrs)
	}
	if gotScope := parsed.ResourceSpans[0].ScopeSpans[0].Scope.Name; gotScope != "github.com/yingzhongshuoqi/wardcage/internal/observability" {
		t.Fatalf("unexpected scope name: %q", gotScope)
	}

	sp := parsed.ResourceSpans[0].ScopeSpans[0].Spans[0]
	if sp.TraceID != traceID || sp.SpanID != spanID || sp.ParentSpanID != parentID {
		t.Fatalf("unexpected trace/span IDs: %+v", sp)
	}
	if sp.StartTimeUnixNano != "1700000000000000123" || sp.EndTimeUnixNano != "1700000000001500456" {
		t.Fatalf("expected decimal string nanosecond timestamps, got start=%q end=%q", sp.StartTimeUnixNano, sp.EndTimeUnixNano)
	}
	if sp.Status.Code != 2 {
		t.Fatalf("expected ERROR status code=2 for nonzero ErrorCode, got %d", sp.Status.Code)
	}

	attrMap := make(map[string]otlpAnyValue, len(sp.Attributes))
	for _, kv := range sp.Attributes {
		attrMap[kv.Key] = kv.Value
	}

	assertStr := func(k, want string) {
		v, ok := attrMap[k]
		if !ok || v.StringValue == nil || *v.StringValue != want {
			t.Fatalf("attr %q = %+v, want string %q", k, v, want)
		}
	}
	assertInt := func(k, want string) {
		v, ok := attrMap[k]
		if !ok || v.IntValue == nil || *v.IntValue != want {
			t.Fatalf("attr %q = %+v, want int string %q", k, v, want)
		}
	}

	assertStr("gen_ai.operation.name", "execute_tool")
	assertStr("gen_ai.tool.name", "write_file")
	assertStr("gen_ai.tool.call.id", "jsonrpc-42")
	assertStr("wardcage.decision", "CLASSIFIER_TIMEOUT")
	assertInt("wardcage.taint_flags", "3")
	assertInt("wardcage.error_code", "-32016")
	assertStr("wardcage.server_id", "fs")
	assertStr("wardcage.session_id", "sess-xyz")
	assertStr("wardcage.audit_entry_hash", "deadbeefcafe")

	if v, ok := attrMap["wardcage.overhead_ms"]; !ok || v.DoubleValue == nil || *v.DoubleValue != 1.5 {
		t.Fatalf("attr wardcage.overhead_ms = %+v, want 1.5", v)
	}
	if v, ok := attrMap["wardcage.classifier_timeout"]; !ok || v.BoolValue == nil || !*v.BoolValue {
		t.Fatalf("attr wardcage.classifier_timeout = %+v, want true", v)
	}
}

func TestOTLPExporter_CloseHonorsContextDeadline(t *testing.T) {
	reqStarted := make(chan struct{}, 1)
	releaseHandler := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case reqStarted <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-releaseHandler:
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	defer close(releaseHandler)

	exp := NewOTLPExporter(OTLPOptions{
		Endpoint:      srv.URL + "/v1/traces",
		FlushInterval: 10 * time.Millisecond,
		MaxBatchSize:  1,
	})
	exp.Enqueue(OtelSpan{
		OperationName: "execute_tool",
		ToolName:      "slow_tool",
		Decision:      "ALLOW",
	})

	select {
	case <-reqStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for slow request to start")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := exp.Close(ctx)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close error = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("Close did not honor ctx deadline promptly: took %v", elapsed)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestW3CTraceparentAndContextCarrier(t *testing.T) {
	tid := protocol.NewTraceID()
	sid := protocol.NewSpanID()
	if !isValidLowerHexID(tid, 32) || !isValidLowerHexID(sid, 16) {
		t.Fatalf("generated invalid trace/span IDs: %q / %q", tid, sid)
	}

	formatted := protocol.FormatTraceparent(strings.ToUpper(tid), strings.ToUpper(sid), true)
	want := "00-" + tid + "-" + sid + "-01"
	if formatted != want {
		t.Fatalf("FormatTraceparent = %q, want %q", formatted, want)
	}

	unsampled := protocol.FormatTraceparent(tid, sid, false)
	if !strings.HasSuffix(unsampled, "-00") {
		t.Fatalf("expected -00 suffix for unsampled, got %q", unsampled)
	}

	gotTID, gotSID, gotSampled, ok := protocol.ParseTraceparent("  00-" + strings.ToUpper(tid) + "-" + strings.ToUpper(sid) + "-03  ")
	if !ok || gotTID != tid || gotSID != sid || !gotSampled {
		t.Fatalf("ParseTraceparent uppercase failed: (%q, %q, %v, %v)", gotTID, gotSID, gotSampled, ok)
	}

	_, _, gotSampled2, ok2 := protocol.ParseTraceparent("00-" + tid + "-" + sid + "-02")
	if !ok2 || gotSampled2 {
		t.Fatalf("expected ok=true, sampled=false for flags=02, got (%v, %v)", ok2, gotSampled2)
	}

	invalidHeaders := []string{
		"",
		"01-" + tid + "-" + sid + "-01",
		"ff-" + tid + "-" + sid + "-01",
		"00-" + strings.Repeat("0", 32) + "-" + sid + "-01",
		"00-" + tid + "-" + strings.Repeat("0", 16) + "-01",
		"00-abc-" + sid + "-01",
		"00-" + tid + "-abc-01",
		"00-" + tid + "-" + sid + "-1",
		"00-" + tid + "-" + sid + "-01-extra",
		"00-" + strings.Repeat("z", 32) + "-" + sid + "-01",
	}
	for _, h := range invalidHeaders {
		if _, _, _, ok := protocol.ParseTraceparent(h); ok {
			t.Fatalf("expected ParseTraceparent(%q) to fail", h)
		}
	}

	// FormatTraceparent replaces invalid/zero IDs with fresh valid IDs.
	fallback := protocol.FormatTraceparent(strings.Repeat("0", 32), "bad", true)
	ftid, fsid, fsampled, fok := protocol.ParseTraceparent(fallback)
	if !fok || !fsampled || ftid == strings.Repeat("0", 32) || fsid == "bad" {
		t.Fatalf("FormatTraceparent did not sanitize invalid IDs: %q", fallback)
	}

	if _, ok := protocol.TraceFromContext(nil); ok {
		t.Fatalf("expected false from nil context")
	}
	if _, ok := protocol.TraceFromContext(context.Background()); ok {
		t.Fatalf("expected false from empty context")
	}
	if _, ok := protocol.TraceFromContext(protocol.WithTraceContext(context.Background(), protocol.TraceContext{})); ok {
		t.Fatalf("expected false for empty TraceContext")
	}

	tc := protocol.TraceContext{TraceID: tid, SpanID: sid, Sampled: true}
	ctx := protocol.WithTraceContext(context.Background(), tc)
	gotTC, ok := protocol.TraceFromContext(ctx)
	if !ok || gotTC != tc {
		t.Fatalf("TraceFromContext = (%+v, %v), want (%+v, true)", gotTC, ok, tc)
	}
}

func TestOTLPExporter_CustomHeadersAndTLS(t *testing.T) {
	var (
		mu          sync.Mutex
		gotAuth     string
		gotTenant   string
		gotCT       string
		gotReceived = make(chan struct{}, 1)
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotTenant = r.Header.Get("X-Tenant")
		gotCT = r.Header.Get("Content-Type")
		mu.Unlock()
		select {
		case gotReceived <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	// Invalid TLS config must return error from NewOTLPExporterWithError and fail closed in NewOTLPExporter.
	if _, err := NewOTLPExporterWithError(OTLPOptions{
		Endpoint: srv.URL + "/v1/traces",
		TLS:      &OTLPTLSConfig{CAFile: filepath.Join(dir, "missing.pem")},
	}); err == nil {
		t.Fatalf("expected error for missing CAFile")
	}
	if _, err := NewOTLPExporterWithError(OTLPOptions{
		Endpoint: srv.URL + "/v1/traces",
		TLS:      &OTLPTLSConfig{CertFile: caPath},
	}); err == nil {
		t.Fatalf("expected error for partial mTLS cert/key config")
	}
	failedExp := NewOTLPExporter(OTLPOptions{
		Endpoint: srv.URL + "/v1/traces",
		TLS:      &OTLPTLSConfig{CAFile: filepath.Join(dir, "missing.pem")},
	})
	if failedExp.Err() == nil {
		t.Fatalf("expected Err() != nil when NewOTLPExporter fails TLS setup")
	}
	if failedExp.Enqueue(OtelSpan{ToolName: "fail_closed"}) {
		t.Fatalf("expected Enqueue=false when exporter failed TLS setup")
	}
	_ = failedExp.Close(context.Background())

	exp, err := NewOTLPExporterWithError(OTLPOptions{
		Endpoint:      srv.URL + "/v1/traces",
		FlushInterval: 10 * time.Millisecond,
		MaxBatchSize:  4,
		Headers: map[string]string{
			"Authorization": "Bearer otel-test-token",
			"X-Tenant":      "wardcage-ci",
		},
		TLS: &OTLPTLSConfig{
			CAFile: caPath,
		},
	})
	if err != nil {
		t.Fatalf("NewOTLPExporterWithError: %v", err)
	}
	defer func() { _ = exp.Close(context.Background()) }()

	if !exp.Enqueue(OtelSpan{
		OperationName: "execute_tool",
		ToolName:      "read_file",
		Decision:      "ALLOW",
	}) {
		t.Fatalf("expected Enqueue=true")
	}

	select {
	case <-gotReceived:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for TLS OTLP request")
	}

	mu.Lock()
	auth, tenant, ct := gotAuth, gotTenant, gotCT
	mu.Unlock()
	if auth != "Bearer otel-test-token" {
		t.Fatalf("Authorization = %q, want %q", auth, "Bearer otel-test-token")
	}
	if tenant != "wardcage-ci" {
		t.Fatalf("X-Tenant = %q, want %q", tenant, "wardcage-ci")
	}
	if ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
}

func TestOTLPExporter_MTLSClientCert(t *testing.T) {
	dir := t.TempDir()
	clientCertPath, clientKeyPath, clientCert := writeTestClientCert(t, dir)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(clientCert)

	var received atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientPool,
	}
	srv.StartTLS()
	defer srv.Close()

	caPath := filepath.Join(dir, "server-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write server-ca.pem: %v", err)
	}

	exp, err := NewOTLPExporterWithError(OTLPOptions{
		Endpoint:      srv.URL + "/v1/traces",
		FlushInterval: 10 * time.Millisecond,
		MaxBatchSize:  1,
		TLS: &OTLPTLSConfig{
			CAFile:   caPath,
			CertFile: clientCertPath,
			KeyFile:  clientKeyPath,
		},
	})
	if err != nil {
		t.Fatalf("NewOTLPExporterWithError mTLS: %v", err)
	}
	defer func() { _ = exp.Close(context.Background()) }()

	exp.Enqueue(OtelSpan{OperationName: "execute_tool", ToolName: "mtls_tool", Decision: "ALLOW"})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if received.Load() > 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for mTLS OTLP delivery")
}

func TestAlertDispatcher_AsyncDeliveryHMACFilteringAndDrain(t *testing.T) {
	var (
		mu         sync.Mutex
		deliveries []struct {
			body      []byte
			signature string
			auth      string
			ct        string
		}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		deliveries = append(deliveries, struct {
			body      []byte
			signature string
			auth      string
			ct        string
		}{
			body:      body,
			signature: r.Header.Get("X-WardCage-Signature-256"),
			auth:      r.Header.Get("Authorization"),
			ct:        r.Header.Get("Content-Type"),
		})
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	m := NewMetrics()
	secret := "hmac-webhook-test-secret"
	disp, err := NewAlertDispatcher(AlertDispatcherOptions{
		Enabled:      true,
		Endpoint:     srv.URL + "/alerts",
		Events:       []string{AlertEventKillSwitch, AlertEventPoisonDetected},
		Headers:      map[string]string{"Authorization": "Bearer webhook-test-token"},
		Secret:       secret,
		AllowPrivate: true,
		Metrics:      m,
	})
	if err != nil {
		t.Fatalf("NewAlertDispatcher: %v", err)
	}
	if disp.QueueCap() != DefaultWebhookQueueCap {
		t.Fatalf("QueueCap = %d, want %d", disp.QueueCap(), DefaultWebhookQueueCap)
	}

	// Filtered-out event should return false without incrementing dropped counter.
	if disp.Enqueue(SecurityAlert{EventType: AlertEventDriftBlocked, Severity: "HIGH"}) {
		t.Fatalf("expected unsubscribed event DRIFT_BLOCKED to be filtered out")
	}
	if m.Snapshot().WebhookAlertsDropped != 0 {
		t.Fatalf("filtered event must not increment dropped counter")
	}

	if !disp.Enqueue(SecurityAlert{
		EventType: AlertEventKillSwitch,
		Severity:  "CRITICAL",
		ServerID:  "fs",
		SessionID: "sess-1",
		Decision:  "KILL_SWITCH",
		ErrorCode: -32010,
		TraceID:   "0123456789abcdef0123456789abcdef",
		SpanID:    "0123456789abcdef",
		Reason:    "manual emergency stop",
	}) {
		t.Fatalf("expected KILL_SWITCH alert to enqueue")
	}
	if !disp.Enqueue(SecurityAlert{
		EventType: AlertEventPoisonDetected,
		Severity:  "HIGH",
		ServerID:  "web",
		ToolName:  "fetch_page",
		Decision:  "BLOCK",
		ErrorCode: -32011,
		Reason:    "prompt injection marker",
	}) {
		t.Fatalf("expected POISON_DETECTED alert to enqueue")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := disp.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if disp.Enqueue(SecurityAlert{EventType: AlertEventKillSwitch}) {
		t.Fatalf("expected Enqueue=false after Close")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(deliveries) != 2 {
		t.Fatalf("got %d deliveries, want 2", len(deliveries))
	}

	for i, d := range deliveries {
		if d.auth != "Bearer webhook-test-token" {
			t.Fatalf("delivery %d Authorization = %q", i, d.auth)
		}
		if d.ct != "application/json" {
			t.Fatalf("delivery %d Content-Type = %q", i, d.ct)
		}
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write(d.body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if d.signature != wantSig {
			t.Fatalf("delivery %d signature = %q, want %q", i, d.signature, wantSig)
		}
		var alert SecurityAlert
		if err := json.Unmarshal(d.body, &alert); err != nil {
			t.Fatalf("delivery %d invalid JSON: %v", i, err)
		}
		if alert.TimestampUTC == "" {
			t.Fatalf("delivery %d expected populated TimestampUTC", i)
		}
	}

	snap := m.Snapshot()
	if snap.WebhookAlertsSent != 2 || snap.WebhookAlertsDropped != 0 || snap.WebhookAlertsErrors != 0 {
		t.Fatalf("unexpected webhook metrics: %+v", snap)
	}
	prom := m.RenderPrometheus()
	for _, want := range []string{
		"wardcage_webhook_alerts_sent_total 2",
		"wardcage_webhook_alerts_dropped_total 0",
		"wardcage_webhook_alerts_errors_total 0",
	} {
		if !strings.Contains(prom, want) {
			t.Fatalf("Prometheus output missing %q\n%s", want, prom)
		}
	}
}

func TestAlertDispatcher_SSRFBlockingAndQueueDropAndErrorMetric(t *testing.T) {
	blockedURLs := []string{
		"http://127.0.0.1:8080/hook",
		"http://localhost:9000/hook",
		"http://169.254.169.254/latest/meta-data",
		"ftp://example.com/hook",
	}
	for _, raw := range blockedURLs {
		if _, err := NewAlertDispatcher(AlertDispatcherOptions{
			Enabled:  true,
			Endpoint: raw,
		}); err == nil {
			t.Fatalf("expected SSRF/scheme validation error for %q", raw)
		}
	}

	// Queue overflow drop test with blocking HTTP handler.
	blockCh := make(chan struct{})
	started := make(chan struct{}, 1)
	srvSlow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-blockCh:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srvSlow.Close()

	m := NewMetrics()
	disp, err := NewAlertDispatcher(AlertDispatcherOptions{
		Enabled:      true,
		Endpoint:     srvSlow.URL + "/slow",
		AllowPrivate: true,
		QueueCap:     2,
		Timeout:      5 * time.Second,
		Metrics:      m,
	})
	if err != nil {
		t.Fatalf("NewAlertDispatcher slow: %v", err)
	}

	// Empty Events defaults to all 4 critical alert types.
	for _, ev := range []string{AlertEventKillSwitch, AlertEventDriftBlocked, AlertEventPoisonDetected, AlertEventSecretLeak} {
		if !disp.allowedEvents[ev] {
			t.Fatalf("expected default subscription to include %q", ev)
		}
	}

	// Verify dialer.Control and CheckRedirect enforce SSRF blocks when AllowPrivate=false.
	ssrfClient, err := newWebhookHTTPClient(false, time.Second, nil, nil)
	if err != nil {
		t.Fatalf("newWebhookHTTPClient: %v", err)
	}
	tr, ok := ssrfClient.Transport.(*http.Transport)
	if !ok || tr.DialContext == nil {
		t.Fatalf("expected *http.Transport with DialContext")
	}
	if _, dialErr := tr.DialContext(context.Background(), "tcp", "127.0.0.1:443"); !protocol.IsSSRFError(dialErr) {
		t.Fatalf("expected SSRF error from DialContext to 127.0.0.1, got %v", dialErr)
	}
	origReq, _ := http.NewRequest(http.MethodPost, "https://siem.example.com/hook", nil)
	redirReq, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1/internal", nil)
	if redirErr := ssrfClient.CheckRedirect(redirReq, []*http.Request{origReq}); !protocol.IsSSRFError(redirErr) {
		t.Fatalf("expected SSRF error on https->http/private redirect, got %v", redirErr)
	}

	// First alert gets picked up by worker and blocks inside HTTP handler.
	if !disp.Enqueue(SecurityAlert{EventType: AlertEventSecretLeak, Severity: "HIGH"}) {
		t.Fatalf("expected first alert enqueue")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for worker to start first HTTP call")
	}

	// Fill QueueCap=2 while worker is blocked, then verify 4th drops immediately.
	if !disp.Enqueue(SecurityAlert{EventType: AlertEventKillSwitch}) {
		t.Fatalf("expected queue slot 1 to succeed")
	}
	if !disp.Enqueue(SecurityAlert{EventType: AlertEventDriftBlocked}) {
		t.Fatalf("expected queue slot 2 to succeed")
	}
	if disp.Enqueue(SecurityAlert{EventType: AlertEventPoisonDetected}) {
		t.Fatalf("expected 4th alert to drop when bounded queue is full")
	}
	if m.Snapshot().WebhookAlertsDropped != 1 {
		t.Fatalf("expected WebhookAlertsDropped=1, got %d", m.Snapshot().WebhookAlertsDropped)
	}

	close(blockCh)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := disp.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	snap := m.Snapshot()
	if snap.WebhookAlertsErrors != 3 {
		t.Fatalf("expected WebhookAlertsErrors=3 for HTTP 500 responses, got %d", snap.WebhookAlertsErrors)
	}
	if snap.WebhookAlertsSent != 0 {
		t.Fatalf("expected WebhookAlertsSent=0, got %d", snap.WebhookAlertsSent)
	}
}

func writeTestClientCert(t *testing.T, dir string) (certPath, keyPath string, cert *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "wardcage-test-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPath = filepath.Join(dir, "client.pem")
	keyPath = filepath.Join(dir, "client.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write client.pem: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write client.key: %v", err)
	}
	return certPath, keyPath, parsed
}

func TestAlertDispatcher_HITLRequiredSubscription(t *testing.T) {
	var mu sync.Mutex
	var got []SecurityAlert
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a SecurityAlert
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		got = append(got, a)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// 1. Default empty Events keeps only the 4 critical default events (ignores HITL_REQUIRED without error).
	mDefault := NewMetrics()
	dispDefault, err := NewAlertDispatcher(AlertDispatcherOptions{
		Enabled:      true,
		Endpoint:     srv.URL + "/alerts",
		AllowPrivate: true,
		Metrics:      mDefault,
	})
	if err != nil {
		t.Fatalf("NewAlertDispatcher default: %v", err)
	}
	if dispDefault.Enqueue(SecurityAlert{EventType: AlertEventHITLRequired, Severity: "high"}) {
		t.Fatal("expected HITL_REQUIRED not to be subscribed by default when Events is empty")
	}
	_ = dispDefault.Close(context.Background())

	// 2. Explicit Events containing HITL_REQUIRED delivers it cleanly.
	mHITL := NewMetrics()
	dispHITL, err := NewAlertDispatcher(AlertDispatcherOptions{
		Enabled:      true,
		Endpoint:     srv.URL + "/alerts",
		Events:       []string{AlertEventHITLRequired},
		AllowPrivate: true,
		Metrics:      mHITL,
	})
	if err != nil {
		t.Fatalf("NewAlertDispatcher HITL_REQUIRED: %v", err)
	}
	if !dispHITL.Enqueue(SecurityAlert{
		EventType: AlertEventHITLRequired,
		Severity:  "high",
		ServerID:  "fs",
		SessionID: "sess-hitl",
		ToolName:  "delete_file",
		Decision:  "HITL_REQUIRED",
		ErrorCode: -32014,
		Reason:    "requires_approval",
	}) {
		t.Fatal("expected HITL_REQUIRED alert to enqueue when explicitly subscribed")
	}
	if err := dispHITL.Close(context.Background()); err != nil {
		t.Fatalf("Close dispHITL: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].EventType != AlertEventHITLRequired || got[0].ToolName != "delete_file" {
		t.Fatalf("unexpected delivered HITL_REQUIRED alerts: %+v", got)
	}
	if snap := mHITL.Snapshot(); snap.WebhookAlertsSent != 1 || snap.WebhookAlertsErrors != 0 {
		t.Fatalf("unexpected metrics: %+v", snap)
	}
}
