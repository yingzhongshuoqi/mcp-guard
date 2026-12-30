package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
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

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/policy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
	"github.com/yingzhongshuoqi/mcp-guard/internal/scanner"
	"github.com/yingzhongshuoqi/mcp-guard/internal/taint"
)

// 1. SEC-01: Adversarial Host & Origin edge cases.
func TestWave1Challenger_SEC01_HostAndOriginEdgeCases(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "up-c-sec01")
		_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"s","version":"1.0"}}}`)
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Servers["s1"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
	}
	handler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:     cfg,
		ListenPort: "8787",
		Standalone: true,
	})

	doReq := func(host, origin, xffHost string) int {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/mcp/s1", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
		req.Host = host
		req.Header.Set("Content-Type", "application/json")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if xffHost != "" {
			req.Header.Set("X-Forwarded-Host", xffHost)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	rejected := []struct {
		name    string
		host    string
		origin  string
		xffHost string
	}{
		{"ipv6_zone_id", "[::1%25eth0]:8787", "", ""},
		{"ipv6_zone_id_raw", "[::1%eth0]:8787", "", ""},
		{"bare_ipv6_no_brackets", "::1:8787", "", ""},
		{"leading_zero_port", "127.0.0.1:08787", "", ""},
		{"userinfo_at_evil", "127.0.0.1:80@evil.com", "", ""},
		{"origin_subdomain", "127.0.0.1:8787", "http://evil.localhost:8787", ""},
		{"origin_null_lower", "127.0.0.1:8787", "null", ""},
		{"origin_null_upper", "127.0.0.1:8787", "NULL", ""},
		{"origin_empty_port", "127.0.0.1:8787", "http://localhost:", ""},
		{"origin_wrong_port", "127.0.0.1:8787", "http://localhost:9999", ""},
		{"origin_leading_zero_port", "127.0.0.1:8787", "http://localhost:08787", ""},
	}
	for _, tc := range rejected {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if code := doReq(tc.host, tc.origin, tc.xffHost); code != http.StatusForbidden {
				t.Fatalf("Host=%q Origin=%q XFF=%q: got %d, want 403", tc.host, tc.origin, tc.xffHost, code)
			}
		})
	}

	allowed := []struct {
		name    string
		host    string
		origin  string
		xffHost string
	}{
		{"mixed_case_localhost", "Localhost:8787", "http://LocalHost:8787", ""},
		{"ipv6_loopback", "[::1]:8787", "http://[::1]:8787", ""},
		{"x_forwarded_host_ignored", "127.0.0.1:8787", "", "evil.com:8787"},
	}
	for _, tc := range allowed {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			if code := doReq(tc.host, tc.origin, tc.xffHost); code != http.StatusOK {
				t.Fatalf("Host=%q Origin=%q XFF=%q: got %d, want 200", tc.host, tc.origin, tc.xffHost, code)
			}
		})
	}
}

// 2. SEC-02: End-to-end default_action: allow + namespace_prefix: true + readOnlyHint/destructiveHint annotations.
func TestWave1Challenger_SEC02_DefaultAllowNamespaceAndAnnotationsE2E(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req protocol.JSONRPCEnvelope
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Mcp-Session-Id", "up-c-sec02")
		if req.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"s2","version":"1.0"}}}`)
		case "tools/list":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[
				{"name":"write_file","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object"}},
				{"name":"searchDocs","annotations":{"readOnlyHint":true,"destructiveHint":true},"inputSchema":{"type":"object"}},
				{"name":"showStatus","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object"}},
				{"name":"executeShell","inputSchema":{"type":"object"}}
			]}}`, string(req.ID))
		default:
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}]}}`, string(req.ID))
		}
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Security.DefaultAction = config.DefaultActionAllow
	cfg.Security.NamespacePrefix = true
	cfg.Security.TaintPolicy = config.TaintPolicyConfig{
		BlockTagsWhenTainted: []string{"shell_exec"},
	}
	cfg.Servers["s2"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
	}

	taintCli := newCountingTaintClient()
	hitlSpy := &spyHITLClient{}
	handler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:      cfg,
		Standalone:  false,
		PinStore:    scanner.NewMemoryPinStore(),
		TaintClient: taintCli,
		HITLClient:  hitlSpy,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	sid := initHTTPProxySession(t, srv.URL, "s2", nil)
	_, _ = postHTTPProxyJSON(t, srv.URL, "s2", sid, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	// showStatus (low, readOnlyHint=true) passes without HITL.
	rShow, _ := postHTTPProxyJSON(t, srv.URL, "s2", sid, nil, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"s2__showStatus","arguments":{}}}`)
	if rShow.StatusCode != http.StatusOK {
		t.Fatalf("expected s2__showStatus to pass without HITL, got %d", rShow.StatusCode)
	}

	// write_file with readOnlyHint=true MUST NOT downgrade -> HITL rejected (-32013).
	hitlSpy.approve.Store(false)
	rWrite, bWrite := postHTTPProxyJSON(t, srv.URL, "s2", sid, nil, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"s2__write_file","arguments":{}}}`)
	if rWrite.StatusCode != http.StatusForbidden || !strings.Contains(bWrite, "-32013") {
		t.Fatalf("write_file with readOnlyHint=true must still require HITL, got %d %s", rWrite.StatusCode, bWrite)
	}

	// searchDocs with readOnlyHint=true + destructiveHint=true MUST elevate to high -> HITL rejected (-32013).
	rSearchDestr, bSearchDestr := postHTTPProxyJSON(t, srv.URL, "s2", sid, nil, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"s2__searchDocs","arguments":{}}}`)
	if rSearchDestr.StatusCode != http.StatusForbidden || !strings.Contains(bSearchDestr, "-32013") {
		t.Fatalf("searchDocs with destructiveHint=true must elevate to high/HITL, got %d %s", rSearchDestr.StatusCode, bSearchDestr)
	}

	// Taint session -> executeShell MUST block with -32016!
	sessionID, _, _ := handler.GetSessionInfo(sid)
	if _, err := taintCli.SetSessionTaint(context.Background(), sessionID, taint.TaintUntrustedExternal, []string{"TAINT_UNTRUSTED_EXTERNAL"}, "taint", false); err != nil {
		t.Fatal(err)
	}
	rExec, bExec := postHTTPProxyJSON(t, srv.URL, "s2", sid, nil, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"s2__executeShell","arguments":{}}}`)
	if rExec.StatusCode != http.StatusForbidden || !strings.Contains(bExec, "-32016") {
		t.Fatalf("tainted executeShell must block with -32016, got %d %s", rExec.StatusCode, bExec)
	}
}

// 3. SEC-03: file:// traversal on high-risk HITL resource + tainted session on high-risk resource/prompt + drift -> resources/read & prompts/get on HTTP & STDIO.
func TestWave1Challenger_SEC03_EdgeCases(t *testing.T) {
	wsDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("topsecret"), 0o600); err != nil {
		t.Fatal(err)
	}
	docFile := filepath.Join(wsDir, "doc.txt")
	if err := os.WriteFile(docFile, []byte("doc"), 0o600); err != nil {
		t.Fatal(err)
	}

	hitlCalled := atomic.Bool{}
	hitlSpy := &spyHITLClient{onCall: func() { hitlCalled.Store(true) }}

	var drift atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req protocol.JSONRPCEnvelope
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Mcp-Session-Id", "up-c-sec03")
		if req.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"s3","version":"1.0"}}}`)
		case "tools/list":
			desc := "safe"
			if drift.Load() {
				desc = "drifted"
			}
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"t1","description":%q,"inputSchema":{"type":"object"}}]}}`, string(req.ID), desc)
		case "resources/read":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"contents":[{"uri":"file:///x","mimeType":"text/plain","text":"ok"}]}}`, string(req.ID))
		case "prompts/get":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"messages":[{"role":"user","content":{"type":"text","text":"ok"}}]}}`, string(req.ID))
		}
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Security.NamespacePrefix = false
	cfg.Security.AllowedWorkspaceRoots = []string{wsDir}
	cfg.Servers["s3"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		AllowResources: []config.AllowResourceConfig{
			{URIPrefix: testLocalPathToFileURI(wsDir), RiskLevel: "high", RequireHitl: true},
		},
		AllowPrompts: []config.AllowPromptConfig{
			{Name: "high_prompt", RiskLevel: "high"},
		},
	}

	taintCli := newCountingTaintClient()
	auditCli := &mockAuditClient{}
	handler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:       cfg,
		StrictDaemon: false,
		PinStore:     scanner.NewMemoryPinStore(),
		TaintClient:  taintCli,
		AuditClient:  auditCli,
		HITLClient:   hitlSpy,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	sid := initHTTPProxySession(t, srv.URL, "s3", nil)
	_, _ = postHTTPProxyJSON(t, srv.URL, "s3", sid, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	// file:// traversal -> -32015 without HITL!
	travURI := testLocalPathToFileURI(wsDir) + "/../" + filepath.Base(outsideDir) + "/secret.txt"
	rTrav, bTrav := postHTTPProxyJSON(t, srv.URL, "s3", sid, nil, fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":%q}}`, travURI))
	if rTrav.StatusCode != http.StatusForbidden || !strings.Contains(bTrav, "-32015") {
		t.Fatalf("expected 403 -32015 for file:// traversal, got %d %s", rTrav.StatusCode, bTrav)
	}
	if hitlCalled.Load() {
		t.Fatal("HITL must NOT be invoked for -32015 traversal!")
	}

	// Tainted session calling high-risk prompt (require_hitl: false, risk_level: high) -> enforces HITL!
	sessionID, _, _ := handler.GetSessionInfo(sid)
	if _, err := taintCli.SetSessionTaint(context.Background(), sessionID, taint.TaintUntrustedExternal, []string{"TAINT_UNTRUSTED_EXTERNAL"}, "taint", false); err != nil {
		t.Fatal(err)
	}
	hitlSpy.approve.Store(false)
	rTaintDeny, bTaintDeny := postHTTPProxyJSON(t, srv.URL, "s3", sid, nil, `{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"high_prompt"}}`)
	if rTaintDeny.StatusCode != http.StatusForbidden || !strings.Contains(bTaintDeny, "-32013") {
		t.Fatalf("expected 403 -32013 when tainted session calls high-risk prompt and HITL rejects, got %d %s", rTaintDeny.StatusCode, bTaintDeny)
	}

	hitlSpy.approve.Store(true)
	rTaintOK, bTaintOK := postHTTPProxyJSON(t, srv.URL, "s3", sid, nil, `{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"high_prompt"}}`)
	if rTaintOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 when HITL approves high-risk prompt, got %d %s", rTaintOK.StatusCode, bTaintOK)
	}

	// tools/list drift followed immediately by BOTH resources/read and prompts/get in same HTTP session -> -32010!
	drift.Store(true)
	_, _ = postHTTPProxyJSON(t, srv.URL, "s3", sid, nil, `{"jsonrpc":"2.0","id":6,"method":"tools/list"}`)

	rResDrift, bResDrift := postHTTPProxyJSON(t, srv.URL, "s3", sid, nil, fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":%q}}`, testLocalPathToFileURI(docFile)))
	if rResDrift.StatusCode != http.StatusForbidden || !strings.Contains(bResDrift, "-32010") {
		t.Fatalf("expected 403 -32010 on resources/read after drift, got %d %s", rResDrift.StatusCode, bResDrift)
	}
	rPromptDrift, bPromptDrift := postHTTPProxyJSON(t, srv.URL, "s3", sid, nil, `{"jsonrpc":"2.0","id":8,"method":"prompts/get","params":{"name":"high_prompt"}}`)
	if rPromptDrift.StatusCode != http.StatusForbidden || !strings.Contains(bPromptDrift, "-32010") {
		t.Fatalf("expected 403 -32010 on prompts/get after drift, got %d %s", rPromptDrift.StatusCode, bPromptDrift)
	}
}

type spyHITLClient struct {
	approve atomic.Bool
	onCall  func()
}

func (s *spyHITLClient) RequestHITL(_ context.Context, _ policy.HITLCard, _ int) (bool, string, error) {
	if s.onCall != nil {
		s.onCall()
	}
	if s.approve.Load() {
		return true, "approved", nil
	}
	return false, "rejected", nil
}

// 4. PROTO-01: Plain-text/HTML 401 body echoing bearer & forwarded client token, runtime \r\n injection, no session leak on 401 initialize.
func TestWave1Challenger_PROTO01_401HTMLAndCRLFInjection(t *testing.T) {
	t.Setenv("C_BEARER_TOK", "tok_runtime_bearer_secret_999")
	t.Setenv("C_BAD_CRLF", "bad\r\nX-Injected: evil")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp", error="invalid_token"`)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		auth := r.Header.Get("Authorization")
		_, _ = fmt.Fprintf(w, "<html><body>Denied for %s</body></html>", auth)
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Servers["s_bearer"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		AuthBearerSecret:     "TOK",
		InjectedSecrets:      map[string]string{"TOK": "env:C_BEARER_TOK"},
	}
	cfg.Servers["s_oauth"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		ForwardClientAuth:    true,
	}
	cfg.Servers["s_crlf_bearer"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		AuthBearerSecret:     "env:C_BAD_CRLF",
	}
	cfg.Servers["s_crlf_hdr"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		UpstreamHeaders:      map[string]string{"X-Test": "env:C_BAD_CRLF"},
	}

	handler := NewHTTPProxyHandler(HTTPProxyOptions{Config: cfg, Standalone: true})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	r1, b1 := postHTTPProxyJSON(t, srv.URL, "s_bearer", "", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if r1.StatusCode != http.StatusUnauthorized || !strings.Contains(r1.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("expected 401 + WWW-Authenticate, got %d %q", r1.StatusCode, r1.Header.Get("WWW-Authenticate"))
	}
	if strings.Contains(b1, "tok_runtime_bearer_secret_999") || !strings.Contains(b1, policy.RedactedPlaceholder) {
		t.Fatalf("HTML 401 leaked injected bearer token: %s", b1)
	}

	r2, b2 := postHTTPProxyJSON(t, srv.URL, "s_oauth", "", map[string]string{"Authorization": "Bearer client_secret_xyz_12345"}, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", r2.StatusCode)
	}
	if strings.Contains(b2, "client_secret_xyz_12345") || !strings.Contains(b2, policy.RedactedPlaceholder) {
		t.Fatalf("HTML 401 leaked client bearer token: %s", b2)
	}

	if handler.SessionCount() != 0 {
		t.Fatalf("401 initialize leaked into h.sessions: count=%d", handler.SessionCount())
	}
	handler.sessionCatalogsMu.Lock()
	catCount := len(handler.sessionCatalogs)
	handler.sessionCatalogsMu.Unlock()
	if catCount != 0 {
		t.Fatalf("401 initialize leaked into h.sessionCatalogs: count=%d", catCount)
	}

	rCRLF1, _ := postHTTPProxyJSON(t, srv.URL, "s_crlf_bearer", "", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if rCRLF1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for runtime CRLF in auth_bearer_secret, got %d", rCRLF1.StatusCode)
	}
	rCRLF2, _ := postHTTPProxyJSON(t, srv.URL, "s_crlf_hdr", "", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if rCRLF2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for runtime CRLF in upstream_headers, got %d", rCRLF2.StatusCode)
	}
}

// 5. PROTO-02/03/04: String vs int IDs in HITL cancel, batch cancel, HTTP SSE colliding roots/list + ping, DELETE under -race.
func TestWave1Challenger_PROTO02_03_04_ConcurrencyAndIDs(t *testing.T) {
	// A. STDIO: string ID HITL + pipelined & batch notifications/cancelled (using 2024-11-05 helper).
	cfg := config.DefaultConfig()
	cfg.Security.NamespacePrefix = false
	cfg.Daemon.HitlTimeoutSec = 10
	cfg.Servers["s1"] = config.ServerConfig{
		Transport:       "stdio",
		TrustOnFirstUse: true,
		AllowTools: []config.AllowToolConfig{
			{Name: "safe_op", RiskLevel: "high", RequireHitl: true},
		},
	}

	entered := make(chan string, 4)
	var approveNext atomic.Bool
	hitlCli := &blockingCancelHITLClient{entered: entered, approveNext: &approveNext}
	strictFalse := false
	h := startStdioHarness(t, StdioOptions{
		ServerID:     "s1",
		Config:       cfg,
		StrictDaemon: &strictFalse,
		PinStore:     scanner.NewMemoryPinStore(),
		HITLClient:   hitlCli,
		Command:      os.Args[0],
		Args:         []string{"-test.run=^TestHelperProcess$", "--"},
		Env: []string{
			"GO_WANT_HELPER_PROCESS=1",
			"MCP_HELPER_MODE=m1_adv",
		},
		IPCConnector: func(context.Context, string) (*ipc.Client, error) {
			return nil, ipc.ErrUnavailable
		},
	})

	h.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
	h.readEnvelope(t)
	h.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	h.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	h.readEnvelope(t)

	// String ID HITL request, cancelled via batch notifications/cancelled.
	h.send(t, `{"jsonrpc":"2.0","id":"req-str-1","method":"tools/call","params":{"name":"safe_op","arguments":{}}}`)
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for string-id HITL")
	}

	// Wrong type requestId (integer 1 instead of "req-str-1") must NOT cancel; then batch matching string cancels!
	h.send(t, `[{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}]`)
	h.send(t, `[{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"req-str-1","reason":"batch cancel"}}]`)
	lineStr, envStr := h.readEnvelope(t)
	if canonicalIDKey(envStr.ID) != `"req-str-1"` || !strings.Contains(lineStr, "-32013") {
		t.Fatalf("expected string-id cancellation -32013, got %s", lineStr)
	}

	// Rapid pipelined HITL + immediate cancel (without waiting for hitlEntered).
	h.send(t, `{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"safe_op","arguments":{}}}`)
	h.send(t, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":42}}`)
	line42, env42 := h.readEnvelope(t)
	if canonicalIDKey(env42.ID) != "42" || !strings.Contains(line42, "-32013") {
		t.Fatalf("expected rapid pipelined int-id cancellation -32013, got %s", line42)
	}
	h.closeAndWait(t)

	// B. HTTP: batch notifications/cancelled + string ID HITL + colliding roots/list & ping + concurrent DELETE under -race.
	var reverseClientResponses atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":88,\"method\":\"ping\"}\n\n")
			return
		}
		bodyBytes, _ := io.ReadAll(r.Body)
		var env protocol.JSONRPCEnvelope
		_ = json.Unmarshal(bodyBytes, &env)
		if env.Method == "" && env.IsResponse() {
			reverseClientResponses.Add(1)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if env.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Mcp-Session-Id", "up-c-p04")
		switch env.Method {
		case "initialize":
			var p struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(env.Params, &p)
			ver := p.ProtocolVersion
			if ver == "" {
				ver = protocol.Version20250618
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":%q,"capabilities":{},"serverInfo":{"name":"p4","version":"1.0"}}}`, ver)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"t1","inputSchema":{"type":"object"}},{"name":"t_hitl","inputSchema":{"type":"object"}}]}}`, string(env.ID))
		case "tools/call":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\n")
			_, _ = fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"roots/list\"}\n\n")
			_, _ = fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\n\n", string(env.ID))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(env.ID))
		}
	}))
	defer upstream.Close()

	httpEntered := make(chan string, 4)
	var httpApprove atomic.Bool
	httpCfg := config.DefaultConfig()
	httpCfg.Security.NamespacePrefix = false
	httpCfg.Daemon.HitlTimeoutSec = 10
	httpCfg.Servers["p4"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		AllowTools: []config.AllowToolConfig{
			{Name: "t1", RiskLevel: "low"},
			{Name: "t_hitl", RiskLevel: "high", RequireHitl: true},
		},
	}
	handler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:     httpCfg,
		Standalone: true,
		HITLClient: &blockingCancelHITLClient{entered: httpEntered, approveNext: &httpApprove},
	})
	proxySrv := httptest.NewServer(handler)
	defer proxySrv.Close()

	// HTTP 2024-11-05 batch cancellation of string-id HITL.
	initReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/mcp/p4", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`))
	initReq.Header.Set("Content-Type", "application/json")
	initResp, err := http.DefaultClient.Do(initReq)
	if err != nil {
		t.Fatal(err)
	}
	sidBatch := initResp.Header.Get("Mcp-Session-Id")
	_ = initResp.Body.Close()
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "p4", sidBatch, nil, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "p4", sidBatch, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	hitlDone := make(chan int, 1)
	go func() {
		r, _ := postHTTPProxyJSON(t, proxySrv.URL, "p4", sidBatch, nil, `{"jsonrpc":"2.0","id":"http-str-9","method":"tools/call","params":{"name":"t_hitl","arguments":{}}}`)
		hitlDone <- r.StatusCode
	}()
	select {
	case <-httpEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for HTTP string-id HITL")
	}
	rBatchCancel, _ := postHTTPProxyJSON(t, proxySrv.URL, "p4", sidBatch, nil, `[{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"http-str-9"}}]`)
	if rBatchCancel.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for batch notifications/cancelled, got %d", rBatchCancel.StatusCode)
	}
	select {
	case code := <-hitlDone:
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 after batch cancel, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP batch cancel did not unblock HITL")
	}

	// Colliding ping(id=1) & roots/list(id=1) inside tools/call(id=1) SSE stream.
	sid := initHTTPProxySession(t, proxySrv.URL, "p4", nil)
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "p4", sid, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	rSSE, bSSE := postHTTPProxyJSON(t, proxySrv.URL, "p4", sid, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t1","arguments":{}}}`)
	if rSSE.StatusCode != http.StatusOK || !strings.Contains(bSSE, `"method":"ping"`) || !strings.Contains(bSSE, `"method":"roots/list"`) || !strings.Contains(bSSE, `"text":"ok"`) {
		t.Fatalf("SSE colliding reverse requests failed: status=%d body=%s", rSSE.StatusCode, bSSE)
	}
	rResp, _ := postHTTPProxyJSON(t, proxySrv.URL, "p4", sid, nil, `{"jsonrpc":"2.0","id":1,"result":{"roots":[]}}`)
	if rResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for roots/list response, got %d", rResp.StatusCode)
	}

	// GET SSE ping(id=88) + client response id=88 -> 202.
	getReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/mcp/p4", nil)
	getReq.Header.Set("Mcp-Session-Id", sid)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	getBody, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if !strings.Contains(string(getBody), `"method":"ping"`) {
		t.Fatalf("expected ping on GET SSE, got %s", string(getBody))
	}
	rPingResp, _ := postHTTPProxyJSON(t, proxySrv.URL, "p4", sid, nil, `{"jsonrpc":"2.0","id":88,"result":{}}`)
	if rPingResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for GET SSE ping response, got %d", rPingResp.StatusCode)
	}

	// Concurrent DELETE + GET + POST with same Mcp-Session-Id under -race.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodDelete, proxySrv.URL+"/mcp/p4", nil)
			req.Header.Set("Mcp-Session-Id", sid)
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
					t.Errorf("DELETE concurrent status=%d", resp.StatusCode)
				}
			}
		}()
		go func(idx int) {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/mcp/p4", strings.NewReader(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"ping"}`, 100+idx)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Mcp-Session-Id", sid)
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
					t.Errorf("POST concurrent status=%d", resp.StatusCode)
				}
			}
		}(i)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/mcp/p4", nil)
			req.Header.Set("Mcp-Session-Id", sid)
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
					t.Errorf("GET concurrent status=%d", resp.StatusCode)
				}
			}
		}()
	}
	wg.Wait()

	rPostAfter, _ := postHTTPProxyJSON(t, proxySrv.URL, "p4", sid, nil, `{"jsonrpc":"2.0","id":200,"method":"ping"}`)
	if rPostAfter.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on POST after DELETE, got %d", rPostAfter.StatusCode)
	}
	delReq, _ := http.NewRequest(http.MethodDelete, proxySrv.URL+"/mcp/p4", nil)
	delReq.Header.Set("Mcp-Session-Id", sid)
	rDelAfter, _ := http.DefaultClient.Do(delReq)
	_ = rDelAfter.Body.Close()
	if rDelAfter.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on second DELETE, got %d", rDelAfter.StatusCode)
	}
}

var _ = net.SplitHostPort
var _ = bufio.NewReader
var _ = bytes.TrimSpace
