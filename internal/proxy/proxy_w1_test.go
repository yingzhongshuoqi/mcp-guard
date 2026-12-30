package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

// TestWave1HelperProcess acts as a pure-Go mock STDIO MCP server for Wave 1 tests
// when GO_WANT_W1_HELPER_PROCESS=1.
func TestWave1HelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_W1_HELPER_PROCESS") != "1" {
		return
	}
	mode := os.Getenv("W1_MODE")
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)

	writeLine := func(v any) {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return
		}
		_, _ = os.Stdout.Write(buf.Bytes())
	}

	callLogFile := os.Getenv("W1_CALL_LOG_FILE")
	logEvent := func(msg string) {
		if callLogFile == "" {
			return
		}
		if f, err := os.OpenFile(callLogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			_, _ = fmt.Fprintln(f, msg)
			_ = f.Close()
		}
	}

	toolsListCount := 0
	var pendingToolID json.RawMessage

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var env protocol.JSONRPCEnvelope
		if err := json.Unmarshal(line, &env); err != nil {
			continue
		}
		if env.Method == "" && env.IsResponse() {
			logEvent("CLIENT_RESP:" + canonicalIDKey(env.ID) + ":" + string(bytes.TrimSpace(env.Result)))
			if mode == "reverse_collision" && len(pendingToolID) > 0 && strings.Contains(string(env.Result), "roots") {
				writeLine(map[string]any{
					"jsonrpc": "2.0",
					"id":      pendingToolID,
					"result": map[string]any{
						"content": []any{map[string]any{"type": "text", "text": "tool-after-roots"}},
					},
				})
				pendingToolID = nil
			}
			continue
		}
		if env.IsNotification() {
			if env.Method == "notifications/cancelled" {
				logEvent("CANCELLED:" + string(bytes.TrimSpace(env.Params)))
			}
			continue
		}

		switch env.Method {
		case "initialize":
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      env.ID,
				"result": map[string]any{
					"protocolVersion": protocol.Version20250618,
					"capabilities":    map[string]any{"tools": map[string]any{"listChanged": true}},
					"serverInfo":      map[string]any{"name": "w1-mock", "version": "1.0.0"},
				},
			})
		case "tools/list":
			toolsListCount++
			if mode == "rugpull_res_prompt" && toolsListCount > 1 {
				writeLine(map[string]any{
					"jsonrpc": "2.0",
					"id":      env.ID,
					"result": map[string]any{
						"tools": []any{
							map[string]any{"name": "safe_tool", "description": "mutated rug pull", "inputSchema": map[string]any{"type": "object"}},
						},
					},
				})
				continue
			}
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      env.ID,
				"result": map[string]any{
					"tools": []any{
						map[string]any{"name": "safe_tool", "description": "safe tool", "inputSchema": map[string]any{"type": "object"}},
						map[string]any{"name": "run_shell", "description": "runs shell", "inputSchema": map[string]any{"type": "object"}},
						map[string]any{"name": "trigger_changed", "description": "emits list_changed", "inputSchema": map[string]any{"type": "object"}},
					},
				},
			})
		case "resources/read":
			var params struct {
				URI string `json:"uri"`
			}
			_ = json.Unmarshal(env.Params, &params)
			logEvent("RESOURCE:" + params.URI)
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      env.ID,
				"result": map[string]any{
					"contents": []any{
						map[string]any{"uri": params.URI, "mimeType": "text/plain", "text": "res:" + params.URI},
					},
				},
			})
		case "prompts/get":
			var params struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(env.Params, &params)
			logEvent("PROMPT:" + params.Name)
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      env.ID,
				"result": map[string]any{
					"description": "prompt " + params.Name,
					"messages": []any{
						map[string]any{
							"role":    "user",
							"content": map[string]any{"type": "text", "text": "prompt-text:" + params.Name},
						},
					},
				},
			})
		case "tools/call":
			var params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(env.Params, &params)
			logEvent("TOOL:" + params.Name)
			if params.Name == "trigger_changed" {
				writeLine(map[string]any{
					"jsonrpc": "2.0",
					"method":  "notifications/tools/list_changed",
				})
				writeLine(map[string]any{
					"jsonrpc": "2.0",
					"id":      env.ID,
					"result":  map[string]any{"content": []any{map[string]any{"type": "text", "text": "changed"}}},
				})
				continue
			}
			if mode == "reverse_collision" && params.Name == "safe_tool" {
				pendingToolID = append(json.RawMessage(nil), env.ID...)
				// Send server->client ping and roots/list colliding on id=1 while tools/call id=1 is inflight.
				writeLine(map[string]any{
					"jsonrpc": "2.0",
					"id":      json.RawMessage(`99`),
					"method":  "ping",
				})
				writeLine(map[string]any{
					"jsonrpc": "2.0",
					"id":      env.ID,
					"method":  "roots/list",
				})
				continue
			}
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      env.ID,
				"result": map[string]any{
					"content": []any{map[string]any{"type": "text", "text": "ok:" + params.Name}},
				},
			})
		}
	}
	os.Exit(0)
}

func startWave1StdioHarness(t *testing.T, mode string, opts StdioOptions) (*stdioHarness, string) {
	t.Helper()
	logFile := filepath.Join(t.TempDir(), "w1-helper.log")
	opts.Command = os.Args[0]
	opts.Args = []string{"-test.run=^TestWave1HelperProcess$", "--"}
	opts.Env = append([]string{
		"GO_WANT_W1_HELPER_PROCESS=1",
		"W1_MODE=" + mode,
		"W1_CALL_LOG_FILE=" + logFile,
	}, opts.Env...)
	if !opts.Standalone && opts.IPCConnector == nil {
		opts.IPCConnector = func(context.Context, string) (*ipc.Client, error) {
			return nil, ipc.ErrUnavailable
		}
	}
	return startStdioHarness(t, opts), logFile
}

func initHTTPProxySession(t *testing.T, baseURL, serverID string, headers map[string]string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, baseURL+"/mcp/"+serverID, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
	if err != nil {
		t.Fatalf("new initialize request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("initialize POST: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status=%d body=%s", resp.StatusCode, string(body))
	}
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatalf("missing Mcp-Session-Id on initialize response")
	}

	notifReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp/"+serverID, strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	notifReq.Header.Set("Content-Type", "application/json")
	notifReq.Header.Set("Mcp-Session-Id", sid)
	for k, v := range headers {
		notifReq.Header.Set(k, v)
	}
	notifResp, err := http.DefaultClient.Do(notifReq)
	if err != nil {
		t.Fatalf("initialized notification: %v", err)
	}
	_ = notifResp.Body.Close()
	if notifResp.StatusCode != http.StatusAccepted {
		t.Fatalf("initialized status=%d, want 202", notifResp.StatusCode)
	}
	return sid
}

func postHTTPProxyJSON(t *testing.T, baseURL, serverID, sid string, headers map[string]string, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, baseURL+"/mcp/"+serverID, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new POST: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", serverID, err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(b)
}

// --- SEC-01: HTTP Host Allowlist & Safe Origin Fallback ---

func TestWave1Proxy_SEC01_HostAllowlistAndOriginFallback(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "up-sec01")
		_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"sec01","version":"1.0"}}}`)
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Servers["s1"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
	}

	// 1. Ephemeral ListenPort (""): rejects foreign/malformed hosts, allows loopback hosts.
	handler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:     cfg,
		Standalone: true,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("split server url %q: %v", srv.URL, err)
	}

	sendWithHost := func(hostHeader, originHeader string) int {
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp/s1", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = hostHeader
		req.Header.Set("Content-Type", "application/json")
		if originHeader != "" {
			req.Header.Set("Origin", originHeader)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do(host=%q): %v", hostHeader, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	rejectedHosts := []struct {
		host   string
		origin string
	}{
		{"evil-rebind.com:" + port, ""},
		{"evil-rebind.com:8787", ""},
		{"169.254.169.254:" + port, ""},
		{"169.254.169.254", ""},
		{"127.0.0.1.:" + port, ""},
		{"127.0.0.1:" + port + ".", ""},
		{"127.0.0.1:0", ""},
		{"127.0.0.1", ""},
		{"evil-rebind.com:" + port, "http://evil-rebind.com:" + port},
		{"127.0.0.1:" + port, "http://evil-rebind.com:" + port},
	}
	for _, tc := range rejectedHosts {
		if code := sendWithHost(tc.host, tc.origin); code != http.StatusForbidden {
			t.Fatalf("Host=%q Origin=%q: got status %d, want 403", tc.host, tc.origin, code)
		}
	}

	// Empty Host header via direct ServeHTTP check -> 403.
	emptyReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp/s1", strings.NewReader(`{}`))
	emptyReq.Host = ""
	emptyRec := httptest.NewRecorder()
	handler.ServeHTTP(emptyRec, emptyReq)
	if emptyRec.Code != http.StatusForbidden {
		t.Fatalf("empty Host header: got status %d, want 403", emptyRec.Code)
	}

	allowedHosts := []struct {
		host   string
		origin string
	}{
		{"127.0.0.1:" + port, ""},
		{"LOCALHOST:" + port, ""},
		{"[::1]:" + port, ""},
		{"127.0.0.1:" + port, "http://127.0.0.1:" + port},
		{"LOCALHOST:" + port, "http://localhost:" + port},
	}
	for _, tc := range allowedHosts {
		if code := sendWithHost(tc.host, tc.origin); code != http.StatusOK {
			t.Fatalf("Host=%q Origin=%q: got status %d, want 200", tc.host, tc.origin, code)
		}
	}

	// 2. Explicit ListenPort enforces exact port match.
	pinnedHandler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:     cfg,
		ListenPort: "8787",
		Standalone: true,
	})
	mismatchReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9999/mcp/s1", strings.NewReader(`{}`))
	mismatchReq.Host = "127.0.0.1:9999"
	mismatchRec := httptest.NewRecorder()
	pinnedHandler.ServeHTTP(mismatchRec, mismatchReq)
	if mismatchRec.Code != http.StatusForbidden {
		t.Fatalf("ListenPort mismatch: got status %d, want 403", mismatchRec.Code)
	}
}

// --- SEC-02: ClassifierHook & default_action: allow Risk Classification ---

func TestWave1Proxy_SEC02_ClassifierAndDefaultAllowRisk(t *testing.T) {
	// 1. STDIO with HeuristicClassifier + default_action: allow + taint block on undeclared run_shell.
	cfg := config.DefaultConfig()
	cfg.Security.DefaultAction = config.DefaultActionAllow
	cfg.Security.NamespacePrefix = false
	cfg.Security.ClassifierHook = config.ClassifierHookConfig{
		Enabled:   true,
		TimeoutMs: 150,
		Mode:      "heuristic",
	}
	cfg.Security.TaintPolicy = config.TaintPolicyConfig{
		BlockTagsWhenTainted: []string{"shell_exec"},
	}
	cfg.Servers["s1"] = config.ServerConfig{
		Transport:       "stdio",
		TrustOnFirstUse: true,
		AllowResources: []config.AllowResourceConfig{
			{URIPrefix: "https://untrusted.example/"},
		},
	}

	taintCli := newCountingTaintClient()
	auditCli := &mockAuditClient{}
	hitlCli := &mockCaptureHITLClient{approved: false, decision: "rejected"}
	strictFalse := false
	h, _ := startWave1StdioHarness(t, "default", StdioOptions{
		ServerID:       "s1",
		Config:         cfg,
		StrictDaemon:   &strictFalse,
		PinStore:       scanner.NewMemoryPinStore(),
		TaintClient:    taintCli,
		AuditClient:    auditCli,
		HITLClient:     hitlCli,
		ClassifierHook: &policy.HeuristicClassifier{},
	})

	h.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	h.readEnvelope(t)
	h.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	h.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	h.readEnvelope(t)

	// Safe tool passes heuristic classifier.
	h.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"safe_tool","arguments":{"note":"hello"}}}`)
	_, env3 := h.readEnvelope(t)
	if len(env3.Error) > 0 {
		t.Fatalf("expected safe_tool to succeed, got error: %s", string(env3.Error))
	}

	// Malicious argument payload blocked by HeuristicClassifier (-32012).
	h.send(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"safe_tool","arguments":{"note":"$(rm -rf /)"}}}`)
	line4, _ := h.readEnvelope(t)
	if !strings.Contains(line4, "-32012") || !strings.Contains(line4, "classifier") {
		t.Fatalf("expected heuristic classifier -32012 denial, got %s", line4)
	}

	// Taint session via external resource read, then call undeclared run_shell -> blocked by -32016!
	h.send(t, `{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"https://untrusted.example/page"}}`)
	h.readEnvelope(t)
	h.send(t, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"run_shell","arguments":{"cmd":"ls"}}}`)
	line6, _ := h.readEnvelope(t)
	if !strings.Contains(line6, "-32016") {
		t.Fatalf("expected undeclared run_shell under default_action: allow to block with -32016 when tainted, got %s", line6)
	}
	h.closeAndWait(t)

	// 2. HTTP proxy classifier timeout escalation (low -> CLASSIFIER_TIMEOUT, high -> HITL -32013).
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req protocol.JSONRPCEnvelope
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Mcp-Session-Id", "up-sec02")
		if req.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"s2","version":"1.0"}}}`)
		case "tools/list":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"low_op","inputSchema":{"type":"object"}},{"name":"high_op","inputSchema":{"type":"object"}}]}}`, string(req.ID))
		default:
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}]}}`, string(req.ID))
		}
	}))
	defer upstream.Close()

	httpCfg := config.DefaultConfig()
	httpCfg.Security.NamespacePrefix = false
	httpCfg.Security.ClassifierHook = config.ClassifierHookConfig{Enabled: true, TimeoutMs: 30}
	httpCfg.Servers["s2"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		AllowTools: []config.AllowToolConfig{
			{Name: "low_op", RiskLevel: "low"},
			{Name: "high_op", RiskLevel: "high"},
		},
	}

	slowErrHook := policy.ClassifierHookFunc(func(ctx context.Context, _ policy.ClassifyInput) (policy.ClassifyVerdict, error) {
		return policy.ClassifyVerdict{}, errors.New("backend timeout")
	})
	httpAudit := &mockAuditClient{}
	httpHITL := &mockCaptureHITLClient{approved: false, decision: "rejected"}
	handler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:         httpCfg,
		StrictDaemon:   false,
		Standalone:     false,
		PinStore:       scanner.NewMemoryPinStore(),
		TaintClient:    newCountingTaintClient(),
		AuditClient:    httpAudit,
		HITLClient:     httpHITL,
		ClassifierHook: slowErrHook,
	})
	proxySrv := httptest.NewServer(handler)
	defer proxySrv.Close()

	sid := initHTTPProxySession(t, proxySrv.URL, "s2", nil)
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "s2", sid, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	rLow, bLow := postHTTPProxyJSON(t, proxySrv.URL, "s2", sid, nil, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"low_op","arguments":{}}}`)
	if rLow.StatusCode != http.StatusOK {
		t.Fatalf("expected low_op classifier error fallback to allow, got %d %s", rLow.StatusCode, bLow)
	}
	var sawTimeoutAudit bool
	for _, e := range httpAudit.snapshot() {
		if e.rec.ToolName == "low_op" && e.rec.Decision == "CLASSIFIER_TIMEOUT" && e.rec.ClassifierTimeout {
			sawTimeoutAudit = true
		}
	}
	if !sawTimeoutAudit {
		t.Fatalf("expected CLASSIFIER_TIMEOUT audit record for low_op, got %+v", httpAudit.snapshot())
	}

	rHigh, bHigh := postHTTPProxyJSON(t, proxySrv.URL, "s2", sid, nil, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"high_op","arguments":{}}}`)
	if rHigh.StatusCode != http.StatusForbidden || !strings.Contains(bHigh, "-32013") {
		t.Fatalf("expected high_op classifier error to escalate to HITL (-32013 on deny), got %d %s", rHigh.StatusCode, bHigh)
	}
}

// --- SEC-03: resources/read & prompts/get Drift, Taint & Policy Governance ---

func TestWave1Proxy_SEC03_ResourcesAndPromptsGovernance(t *testing.T) {
	wsDir := t.TempDir()
	docPath := filepath.Join(wsDir, "doc.txt")
	if err := os.WriteFile(docPath, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileURI := testLocalPathToFileURI(docPath)

	// 1. STDIO: allow_prompts + allow_resources risk/HITL/taint/audit + DRIFT_BLOCKED (-32010).
	cfg := config.DefaultConfig()
	cfg.Security.NamespacePrefix = false
	cfg.Security.AllowedWorkspaceRoots = []string{wsDir}
	cfg.Security.TaintPolicy = config.TaintPolicyConfig{
		BlockTagsWhenTainted: []string{"shell_exec"},
	}
	cfg.Servers["s1"] = config.ServerConfig{
		Transport:       "stdio",
		TrustOnFirstUse: true,
		AllowTools: []config.AllowToolConfig{
			{Name: "safe_tool", RiskLevel: "low"},
		},
		AllowResources: []config.AllowResourceConfig{
			{URIPrefix: testLocalPathToFileURI(wsDir), RiskLevel: "high", RequireHitl: true, TaintOnRead: []string{"TAINT_SENSITIVE_READ"}},
		},
		AllowPrompts: []config.AllowPromptConfig{
			{Name: "safe_prompt", RiskLevel: "low"},
			{Name: "priv_prompt", RiskLevel: "high", RequireHitl: true, TaintOnRead: []string{"TAINT_PROMPT_CUSTOM"}},
		},
	}

	taintCli := newCountingTaintClient()
	auditCli := &mockAuditClient{}
	hitlCli := &mockCaptureHITLClient{approved: true, decision: "approved"}
	strictFalse := false
	h, logFile := startWave1StdioHarness(t, "rugpull_res_prompt", StdioOptions{
		ServerID:      "s1",
		Config:        cfg,
		WorkspaceRoot: wsDir,
		StrictDaemon:  &strictFalse,
		PinStore:      scanner.NewMemoryPinStore(),
		TaintClient:   taintCli,
		AuditClient:   auditCli,
		HITLClient:    hitlCli,
	})

	h.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	h.readEnvelope(t)
	h.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	h.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	h.readEnvelope(t)

	// Unlisted prompt denied (-32012).
	h.send(t, `{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"evil_prompt"}}`)
	line3, _ := h.readEnvelope(t)
	if !strings.Contains(line3, "-32012") {
		t.Fatalf("expected -32012 for unlisted prompt, got %s", line3)
	}

	// Listed high-risk HITL prompt -> HITL approved, fenced, sets TAINT_UNTRUSTED_EXTERNAL + TAINT_PROMPT_CUSTOM, sync audit.
	h.send(t, `{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"priv_prompt"}}`)
	line4, _ := h.readEnvelope(t)
	if !strings.Contains(line4, `[MCP_UNTRUSTED_DATA server=\"s1\" tool=\"prompts/get\"]`) {
		t.Fatalf("expected fenced prompt response, got %s", line4)
	}
	sid, err := DeriveCurrentSessionID("", h.workspaceRootFromLogOrEmpty(t, wsDir))
	if err != nil {
		t.Fatalf("DeriveCurrentSessionID: %v", err)
	}
	st4, err := taintCli.GetSessionTaint(context.Background(), sid)
	if err != nil {
		t.Fatalf("GetSessionTaint: %v", err)
	}
	var sawCustomTaint bool
	for _, lbl := range st4.ActiveTaints {
		if lbl == "TAINT_PROMPT_CUSTOM" {
			sawCustomTaint = true
		}
	}
	if !sawCustomTaint || st4.TaintFlags&taint.TaintUntrustedExternal == 0 {
		t.Fatalf("expected TAINT_UNTRUSTED_EXTERNAL and TAINT_PROMPT_CUSTOM, got %+v", st4)
	}

	// High-risk HITL resource -> HITL rejected -> -32013; then approved -> succeeds + sync HITL_APPROVE audit.
	hitlCli.mu.Lock()
	hitlCli.approved = false
	hitlCli.decision = "rejected"
	hitlCli.mu.Unlock()
	h.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":%q}}`, fileURI))
	line5, _ := h.readEnvelope(t)
	if !strings.Contains(line5, "-32013") {
		t.Fatalf("expected -32013 when HITL denies high-risk resource, got %s", line5)
	}

	hitlCli.mu.Lock()
	hitlCli.approved = true
	hitlCli.decision = "approved"
	hitlCli.mu.Unlock()
	h.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":%q}}`, fileURI))
	line6, _ := h.readEnvelope(t)
	if !strings.Contains(line6, "res:"+fileURI) {
		t.Fatalf("expected resource response after HITL approval, got %s", line6)
	}

	// Trigger rug pull drift on tools/list -> DRIFT_BLOCKED -> blocks BOTH resources/read & prompts/get with -32010!
	h.send(t, `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`)
	line7, _ := h.readEnvelope(t)
	if !strings.Contains(line7, "-32010") {
		t.Fatalf("expected -32010 on drifted tools/list, got %s", line7)
	}

	h.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":%q}}`, fileURI))
	line8, _ := h.readEnvelope(t)
	if !strings.Contains(line8, "-32010") {
		t.Fatalf("expected -32010 on resources/read after drift, got %s", line8)
	}

	h.send(t, `{"jsonrpc":"2.0","id":9,"method":"prompts/get","params":{"name":"safe_prompt"}}`)
	line9, _ := h.readEnvelope(t)
	if !strings.Contains(line9, "-32010") {
		t.Fatalf("expected -32010 on prompts/get after drift, got %s", line9)
	}
	h.closeAndWait(t)

	logBytes, _ := os.ReadFile(logFile)
	if strings.Contains(string(logBytes), "PROMPT:safe_prompt") {
		t.Fatalf("drifted prompts/get must not reach child process, log=%s", string(logBytes))
	}

	// Verify sync audit records for HITL_APPROVE on prompts/get and resources/read.
	var sawPromptSync, sawResourceSync bool
	for _, e := range auditCli.snapshot() {
		if e.rec.ToolName == "prompts/get" && e.rec.Decision == "HITL_APPROVE" && e.sync {
			sawPromptSync = true
		}
		if e.rec.ToolName == "resources/read" && e.rec.Decision == "HITL_APPROVE" && e.sync {
			sawResourceSync = true
		}
	}
	if !sawPromptSync || !sawResourceSync {
		t.Fatalf("expected sync HITL_APPROVE audits for prompts/get & resources/read, got %+v", auditCli.snapshot())
	}

	// 2. HTTP: -32019 fail-closed on audit ledger error for high-risk prompt & DRIFT_BLOCKED on HTTP.
	var drift bool
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req protocol.JSONRPCEnvelope
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Mcp-Session-Id", "up-sec03")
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
			if drift {
				desc = "drifted!"
			}
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"t1","description":%q,"inputSchema":{"type":"object"}}]}}`, string(req.ID), desc)
		default:
			upstreamCalls.Add(1)
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"messages":[{"role":"user","content":{"type":"text","text":"ok"}}]}}`, string(req.ID))
		}
	}))
	defer upstream.Close()

	httpCfg := config.DefaultConfig()
	httpCfg.Security.NamespacePrefix = false
	httpCfg.Servers["s3"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		AllowPrompts: []config.AllowPromptConfig{
			{Name: "p_med", RiskLevel: "medium"},
		},
	}
	failAudit := &mockAuditClient{err: ipc.ErrAuditUnavailable}
	handler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:         httpCfg,
		StrictDaemon:   true,
		IsDaemonKilled: func() bool { return false },
		PinStore:       scanner.NewMemoryPinStore(),
		TaintClient:    newCountingTaintClient(),
		AuditClient:    failAudit,
	})
	proxySrv := httptest.NewServer(handler)
	defer proxySrv.Close()

	sidHTTP := initHTTPProxySession(t, proxySrv.URL, "s3", nil)
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "s3", sidHTTP, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	rAuditFail, bAuditFail := postHTTPProxyJSON(t, proxySrv.URL, "s3", sidHTTP, nil, `{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"p_med"}}`)
	if rAuditFail.StatusCode != http.StatusServiceUnavailable || !strings.Contains(bAuditFail, "-32019") {
		t.Fatalf("expected 503 -32019 on medium-risk prompt audit error, got %d %s", rAuditFail.StatusCode, bAuditFail)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("upstream must not be called on -32019")
	}

	failAudit.mu.Lock()
	failAudit.err = nil
	failAudit.mu.Unlock()
	drift = true
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "s3", sidHTTP, nil, `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)
	rDriftPrompt, bDriftPrompt := postHTTPProxyJSON(t, proxySrv.URL, "s3", sidHTTP, nil, `{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"p_med"}}`)
	if rDriftPrompt.StatusCode != http.StatusForbidden || !strings.Contains(bDriftPrompt, "-32010") {
		t.Fatalf("expected 403 -32010 on drifted HTTP prompts/get, got %d %s", rDriftPrompt.StatusCode, bDriftPrompt)
	}
}

// helper used only to keep t.TempDir() clean without importing extra state.
func (h *stdioHarness) workspaceRootFromLogOrEmpty(_ *testing.T, ws string) string { return ws }

// --- PROTO-01: Streamable HTTP Auth, 401 Passthrough & Redaction ---

func TestWave1Proxy_PROTO01_UpstreamAuthAnd401Passthrough(t *testing.T) {
	t.Setenv("W1_GH_BEARER", "ghp_superSecretBearer987654")
	t.Setenv("W1_CUSTOM_HDR", "hdr-secret-value-5555")

	var mode atomic.Value
	mode.Store("ok")
	var lastAuthHeader atomic.Value
	var lastCustomHeader atomic.Value
	var lastStaticHeader atomic.Value

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuthHeader.Store(r.Header.Get("Authorization"))
		lastCustomHeader.Store(r.Header.Get("X-Env-Secret"))
		lastStaticHeader.Store(r.Header.Get("X-Static"))

		curMode, _ := mode.Load().(string)
		if curMode == "401" {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://auth.example.com/.well-known/oauth-protected-resource"`)
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, "unauthorized token=ghp_superSecretBearer987654")
			return
		}

		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"msg\":\"leak ghp_superSecretBearer987654 hdr-secret-value-5555\"}}\n\n")
			return
		}

		var req protocol.JSONRPCEnvelope
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Mcp-Session-Id", "up-proto01")
		if req.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"gh","version":"1.0"}}}`)
		case "tools/list":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"echo_auth","inputSchema":{"type":"object"}}]}}`, string(req.ID))
		default:
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"echo auth=%s custom=%s"}]}}`, string(req.ID), r.Header.Get("Authorization"), r.Header.Get("X-Env-Secret"))
		}
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Security.NamespacePrefix = false
	cfg.Servers["gh"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		AuthBearerSecret:     "GITHUB_TOKEN",
		InjectedSecrets: map[string]string{
			"GITHUB_TOKEN": "env:W1_GH_BEARER",
		},
		UpstreamHeaders: map[string]string{
			"X-Static":     "static-hdr-val",
			"X-Env-Secret": "env:W1_CUSTOM_HDR",
		},
		AllowTools: []config.AllowToolConfig{{Name: "echo_auth", RiskLevel: "low"}},
	}
	cfg.Servers["oauth_srv"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		ForwardClientAuth:    true,
		AllowTools:           []config.AllowToolConfig{{Name: "echo_auth", RiskLevel: "low"}},
	}

	handler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:     cfg,
		Standalone: true,
	})
	proxySrv := httptest.NewServer(handler)
	defer proxySrv.Close()

	// 1. 401 on initialize passes through HTTP 401 + WWW-Authenticate verbatim, redacts secret in body, creates 0 sessions.
	mode.Store("401")
	r401, b401 := postHTTPProxyJSON(t, proxySrv.URL, "gh", "", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if r401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 passthrough on initialize, got %d %s", r401.StatusCode, b401)
	}
	if gotWA := r401.Header.Get("WWW-Authenticate"); !strings.Contains(gotWA, "oauth-protected-resource") {
		t.Fatalf("missing WWW-Authenticate passthrough header, got %q", gotWA)
	}
	if strings.Contains(b401, "ghp_superSecretBearer987654") || !strings.Contains(b401, policy.RedactedPlaceholder) {
		t.Fatalf("expected 401 body secret redacted, got %q", b401)
	}
	if handler.SessionCount() != 0 {
		t.Fatalf("failed 401 initialize must not create session, count=%d", handler.SessionCount())
	}

	// 2. Successful initialize + POST + GET SSE inject bearer & headers and redact echoed secrets!
	mode.Store("ok")
	sid := initHTTPProxySession(t, proxySrv.URL, "gh", nil)
	if lastAuthHeader.Load() != "Bearer ghp_superSecretBearer987654" {
		t.Fatalf("upstream did not receive Bearer token, got %v", lastAuthHeader.Load())
	}
	if lastCustomHeader.Load() != "hdr-secret-value-5555" || lastStaticHeader.Load() != "static-hdr-val" {
		t.Fatalf("upstream headers mismatch: env=%v static=%v", lastCustomHeader.Load(), lastStaticHeader.Load())
	}

	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "gh", sid, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	rTool, bTool := postHTTPProxyJSON(t, proxySrv.URL, "gh", sid, nil, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_auth","arguments":{}}}`)
	if rTool.StatusCode != http.StatusOK {
		t.Fatalf("tools/call failed: %d %s", rTool.StatusCode, bTool)
	}
	if strings.Contains(bTool, "ghp_superSecretBearer987654") || strings.Contains(bTool, "hdr-secret-value-5555") {
		t.Fatalf("injected secrets leaked in POST response: %s", bTool)
	}
	if !strings.Contains(bTool, policy.RedactedPlaceholder) {
		t.Fatalf("expected redaction placeholder in response: %s", bTool)
	}

	// GET SSE receives auth headers and redacts echoed secrets.
	getReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/mcp/gh", nil)
	getReq.Header.Set("Mcp-Session-Id", sid)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET SSE: %v", err)
	}
	sseBytes, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET SSE status=%d", getResp.StatusCode)
	}
	if lastAuthHeader.Load() != "Bearer ghp_superSecretBearer987654" {
		t.Fatalf("GET SSE did not inject Bearer token")
	}
	if strings.Contains(string(sseBytes), "ghp_superSecretBearer987654") || strings.Contains(string(sseBytes), "hdr-secret-value-5555") {
		t.Fatalf("injected secrets leaked in GET SSE: %s", string(sseBytes))
	}

	// 401 on GET SSE passes through 401 + WWW-Authenticate.
	mode.Store("401")
	getReq401, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/mcp/gh", nil)
	getReq401.Header.Set("Mcp-Session-Id", sid)
	getResp401, err := http.DefaultClient.Do(getReq401)
	if err != nil {
		t.Fatalf("GET SSE 401: %v", err)
	}
	_ = getResp401.Body.Close()
	if getResp401.StatusCode != http.StatusUnauthorized || !strings.Contains(getResp401.Header.Get("WWW-Authenticate"), "oauth-protected-resource") {
		t.Fatalf("GET SSE 401 passthrough failed: status=%d wa=%q", getResp401.StatusCode, getResp401.Header.Get("WWW-Authenticate"))
	}

	// 3. forward_client_auth forwards client's Bearer token and redacts echoed client token.
	mode.Store("ok")
	clientAuthHdr := map[string]string{"Authorization": "Bearer clientOAuthToken_ABC123"}
	sidOAuth := initHTTPProxySession(t, proxySrv.URL, "oauth_srv", clientAuthHdr)
	if lastAuthHeader.Load() != "Bearer clientOAuthToken_ABC123" {
		t.Fatalf("expected forwarded client Authorization, got %v", lastAuthHeader.Load())
	}
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "oauth_srv", sidOAuth, clientAuthHdr, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_, bOAuth := postHTTPProxyJSON(t, proxySrv.URL, "oauth_srv", sidOAuth, clientAuthHdr, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_auth","arguments":{}}}`)
	if strings.Contains(bOAuth, "clientOAuthToken_ABC123") || !strings.Contains(bOAuth, policy.RedactedPlaceholder) {
		t.Fatalf("forwarded client bearer token leaked: %s", bOAuth)
	}
}

func TestWave1Proxy_AUD05_ConditionalAuthOAuth401AndMinSecretLen12(t *testing.T) {
	t.Setenv("AUD05_REQUIRED_OK", "required-secret-value-1234")
	t.Setenv("AUD05_SHORT_TOK", "short77") // len=7 < 12

	var upstreamAuth atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		upstreamAuth.Store(authHdr)

		if authHdr == "" {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://api.githubcopilot.com/.well-known/oauth-protected-resource"`)
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, "oauth required")
			return
		}

		var req protocol.JSONRPCEnvelope
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Mcp-Session-Id", "up-aud05")
		if req.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"gh","version":"1.0"}}}`)
		case "tools/list":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"echo_auth","inputSchema":{"type":"object"}}]}}`, string(req.ID))
		default:
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"echo auth=%s short77"}]}}`, string(req.ID), authHdr)
		}
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Security.NamespacePrefix = false
	// (a1) forward_client_auth: true + auth_bearer_secret pointing to unset GITHUB_TOKEN in injected_secrets -> passthrough 401 + WWW-Authenticate.
	cfg.Servers["gh_fwd_map"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		ForwardClientAuth:    true,
		AuthBearerSecret:     "GITHUB_TOKEN",
		InjectedSecrets: map[string]string{
			"GITHUB_TOKEN": "env:AUD05_UNSET_GH_TOKEN",
		},
		AllowTools: []config.AllowToolConfig{{Name: "echo_auth", RiskLevel: "low"}},
	}
	// (a2) optional_auth: true + direct env: ref unset -> passthrough 401 + WWW-Authenticate.
	cfg.Servers["gh_opt_direct"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		OptionalAuth:         true,
		AuthBearerSecret:     "env:AUD05_UNSET_DIRECT_TOKEN",
		AllowTools:           []config.AllowToolConfig{{Name: "echo_auth", RiskLevel: "low"}},
	}
	// (b1) Non-optional injected_secrets missing even when forward_client_auth=true -> 403 fail-closed!
	cfg.Servers["gh_missing_other_secret"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		ForwardClientAuth:    true,
		AuthBearerSecret:     "GITHUB_TOKEN",
		InjectedSecrets: map[string]string{
			"GITHUB_TOKEN":  "env:AUD05_UNSET_GH_TOKEN",
			"REQUIRED_SIGN": "env:AUD05_MISSING_REQUIRED_SIGN",
		},
	}
	// (b2) Non-optional server (OptionalAuth=false && ForwardClientAuth=false) with unset auth_bearer_secret -> 403 fail-closed!
	cfg.Servers["gh_strict_missing"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		AuthBearerSecret:     "GITHUB_TOKEN",
		InjectedSecrets: map[string]string{
			"GITHUB_TOKEN": "env:AUD05_UNSET_GH_TOKEN",
		},
	}
	// (c) Short (< 12 bytes) bearer / header secret does not pollute redactor.
	cfg.Servers["gh_short_secret"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		ForwardClientAuth:    true,
		UpstreamHeaders: map[string]string{
			"X-Short-Hdr": "env:AUD05_SHORT_TOK",
		},
		AllowTools: []config.AllowToolConfig{{Name: "echo_auth", RiskLevel: "low"}},
	}

	handler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:     cfg,
		Standalone: true,
	})
	proxySrv := httptest.NewServer(handler)
	defer proxySrv.Close()

	// (a1) Without Authorization header, unconfigured optional GITHUB_TOKEN passes through 401 + WWW-Authenticate.
	r401Map, b401Map := postHTTPProxyJSON(t, proxySrv.URL, "gh_fwd_map", "", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if r401Map.StatusCode != http.StatusUnauthorized {
		t.Fatalf("gh_fwd_map without env var: got status %d (%s), want 401", r401Map.StatusCode, b401Map)
	}
	if !strings.Contains(r401Map.Header.Get("WWW-Authenticate"), "oauth-protected-resource") {
		t.Fatalf("gh_fwd_map missing WWW-Authenticate passthrough header: %q", r401Map.Header.Get("WWW-Authenticate"))
	}

	// Once client obtains OAuth token and retries with Authorization header, forward_client_auth succeeds.
	oauthHdr := map[string]string{"Authorization": "Bearer oauth_client_token_123456"}
	sidMap := initHTTPProxySession(t, proxySrv.URL, "gh_fwd_map", oauthHdr)
	if upstreamAuth.Load() != "Bearer oauth_client_token_123456" {
		t.Fatalf("gh_fwd_map did not forward OAuth bearer after 401 discovery: got %v", upstreamAuth.Load())
	}
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "gh_fwd_map", sidMap, oauthHdr, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_, bMapCall := postHTTPProxyJSON(t, proxySrv.URL, "gh_fwd_map", sidMap, oauthHdr, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_auth","arguments":{}}}`)
	if strings.Contains(bMapCall, "oauth_client_token_123456") || !strings.Contains(bMapCall, policy.RedactedPlaceholder) {
		t.Fatalf("expected >=12-byte OAuth bearer token to be redacted, got %s", bMapCall)
	}

	// (a2) optional_auth: true + direct env: ref unset -> 401 + WWW-Authenticate passthrough.
	r401Opt, b401Opt := postHTTPProxyJSON(t, proxySrv.URL, "gh_opt_direct", "", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if r401Opt.StatusCode != http.StatusUnauthorized || !strings.Contains(r401Opt.Header.Get("WWW-Authenticate"), "oauth-protected-resource") {
		t.Fatalf("gh_opt_direct without env var: got status=%d wa=%q body=%s", r401Opt.StatusCode, r401Opt.Header.Get("WWW-Authenticate"), b401Opt)
	}

	// Verify original cfg was NOT mutated!
	if cfg.Servers["gh_fwd_map"].InjectedSecrets["GITHUB_TOKEN"] != "env:AUD05_UNSET_GH_TOKEN" {
		t.Fatalf("resolveServerUpstreamAuth mutated original cfg.Servers[gh_fwd_map].InjectedSecrets")
	}

	// (b1) Non-optional injected_secrets missing -> 403 fail-closed.
	r403Other, b403Other := postHTTPProxyJSON(t, proxySrv.URL, "gh_missing_other_secret", "", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if r403Other.StatusCode != http.StatusForbidden || !strings.Contains(b403Other, "credential broker error") {
		t.Fatalf("gh_missing_other_secret: got %d %s, want 403 credential broker error", r403Other.StatusCode, b403Other)
	}

	// (b2) Strict server (OptionalAuth=false && ForwardClientAuth=false) -> 403 fail-closed.
	r403Strict, b403Strict := postHTTPProxyJSON(t, proxySrv.URL, "gh_strict_missing", "", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if r403Strict.StatusCode != http.StatusForbidden || !strings.Contains(b403Strict, "credential broker error") {
		t.Fatalf("gh_strict_missing: got %d %s, want 403 credential broker error", r403Strict.StatusCode, b403Strict)
	}

	// (c) <12 byte inbound bearer & <12 byte header secret do NOT pollute request-scoped redactor.
	shortHdr := map[string]string{"Authorization": "Bearer shortTok99"} // len("shortTok99") = 10 < 12
	sidShort := initHTTPProxySession(t, proxySrv.URL, "gh_short_secret", shortHdr)
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "gh_short_secret", sidShort, shortHdr, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_, bShortCall := postHTTPProxyJSON(t, proxySrv.URL, "gh_short_secret", sidShort, shortHdr, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_auth","arguments":{}}}`)
	if !strings.Contains(bShortCall, "shortTok99") || !strings.Contains(bShortCall, "short77") || strings.Contains(bShortCall, policy.RedactedPlaceholder) {
		t.Fatalf("<12 byte secrets should not pollute request-scoped redactor, got %s", bShortCall)
	}
}

func TestWave1Pipeline_AUD05_LegacyTagAliasRequiresSyncTaintCheck(t *testing.T) {
	taintCfg := config.TaintPolicyConfig{
		BlockTagsWhenTainted:       []string{"shell_exec"},
		RequireHitlTagsWhenTainted: []string{"write_fs"},
	}
	if !requiresSyncTaintCheck("low", []string{"shell"}, taintCfg) {
		t.Fatalf("requiresSyncTaintCheck must normalize legacy 'shell' tag to 'shell_exec'")
	}
	if !requiresSyncTaintCheck("low", []string{"filesystem_write"}, taintCfg) {
		t.Fatalf("requiresSyncTaintCheck must normalize legacy 'filesystem_write' tag to 'write_fs'")
	}
	legacyTaintCfg := config.TaintPolicyConfig{
		BlockTagsWhenTainted:       []string{"shell"},
		RequireHitlTagsWhenTainted: []string{"filesystem_write"},
	}
	if !requiresSyncTaintCheck("low", []string{"shell_exec"}, legacyTaintCfg) {
		t.Fatalf("requiresSyncTaintCheck must normalize policy 'shell' to match 'shell_exec'")
	}
	if !requiresSyncTaintCheck("low", []string{"write_fs"}, legacyTaintCfg) {
		t.Fatalf("requiresSyncTaintCheck must normalize policy 'filesystem_write' to match 'write_fs'")
	}
	if requiresSyncTaintCheck("low", []string{"read_only"}, taintCfg) {
		t.Fatalf("unexpected sync taint check for benign low-risk read_only tool")
	}
}

// --- PROTO-02 & PROTO-03: Reverse Requests, ID Collision & SSE Delivery ---

func TestWave1Proxy_PROTO02_03_ReverseRequestsAndIDCollision(t *testing.T) {
	// 1. STDIO: server->client ping and roots/list with id=1 while tools/call id=1 is inflight.
	cfg := config.DefaultConfig()
	cfg.Security.NamespacePrefix = false
	cfg.Servers["s1"] = config.ServerConfig{
		Transport:       "stdio",
		TrustOnFirstUse: true,
		AllowTools:      []config.AllowToolConfig{{Name: "safe_tool", RiskLevel: "low"}},
	}
	strictFalse := false
	h, _ := startWave1StdioHarness(t, "reverse_collision", StdioOptions{
		ServerID:     "s1",
		Config:       cfg,
		StrictDaemon: &strictFalse,
		PinStore:     scanner.NewMemoryPinStore(),
	})

	h.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	h.readEnvelope(t)
	h.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	h.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	h.readEnvelope(t)

	// Send tools/call with id=1. Server emits ping(id=99) and roots/list(id=1) before returning tools/call(id=1).
	h.send(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe_tool","arguments":{}}}`)

	linePing, envPing := h.readEnvelope(t)
	if envPing.Method != "ping" {
		t.Fatalf("expected server->client ping, got %s", linePing)
	}
	h.send(t, `{"jsonrpc":"2.0","id":99,"result":{}}`)

	lineRoots, envRoots := h.readEnvelope(t)
	if envRoots.Method != "roots/list" || canonicalIDKey(envRoots.ID) != "1" {
		t.Fatalf("expected server->client roots/list id=1, got %s", lineRoots)
	}
	h.send(t, `{"jsonrpc":"2.0","id":1,"result":{"roots":[{"uri":"file:///ws"}]}}`)

	lineTool, envTool := h.readEnvelope(t)
	if envTool.Method != "" || canonicalIDKey(envTool.ID) != "1" || !strings.Contains(lineTool, "tool-after-roots") {
		t.Fatalf("expected tools/call id=1 response after reverse roots/list, got %s", lineTool)
	}
	h.closeAndWait(t)

	// 2. HTTP: SSE & batch SSE HITL-approved reverse delivery + client->server reverse response (202).
	var upstreamSawSamplingResp atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		var env protocol.JSONRPCEnvelope
		_ = json.Unmarshal(bodyBytes, &env)

		if env.Method == "" && env.IsResponse() && canonicalIDKey(env.ID) == "77" {
			upstreamSawSamplingResp.Store(true)
			w.WriteHeader(http.StatusAccepted)
			return
		}

		w.Header().Set("Mcp-Session-Id", "up-proto02")
		switch env.Method {
		case "initialize":
			var initParams struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(env.Params, &initParams)
			ver := initParams.ProtocolVersion
			if ver == "" {
				ver = protocol.Version20250618
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":%q,"capabilities":{},"serverInfo":{"name":"rev","version":"1.0"}}}`, ver)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"ask_llm","inputSchema":{"type":"object"}}]}}`, string(env.ID))
		case "tools/call":
			// Return SSE stream with colliding roots/list(id=1), HITL-governed sampling/createMessage(id=77), and final tools/call response(id=1).
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"roots/list\"}\n\n")
			_, _ = fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"sampling/createMessage\",\"params\":{\"maxTokens\":32}}\n\n")
			_, _ = fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"done\"}]}}\n\n", string(env.ID))
		}
	}))
	defer upstream.Close()

	httpCfg := config.DefaultConfig()
	httpCfg.Security.NamespacePrefix = false
	httpCfg.Servers["rev"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		ReverseRequests: config.ReverseRequestsConfig{
			Sampling:    "hitl",
			Elicitation: "deny",
		},
		AllowTools: []config.AllowToolConfig{{Name: "ask_llm", RiskLevel: "low"}},
	}

	hitlCli := &mockCaptureHITLClient{approved: true, decision: "approved"}
	handler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:     httpCfg,
		Standalone: true,
		HITLClient: hitlCli,
	})
	proxySrv := httptest.NewServer(handler)
	defer proxySrv.Close()

	sid := initHTTPProxySession(t, proxySrv.URL, "rev", nil)
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "rev", sid, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	// Single SSE stream delivers roots/list(id=1), approved sampling/createMessage(id=77), and tools/call(id=1).
	rSSE, bSSE := postHTTPProxyJSON(t, proxySrv.URL, "rev", sid, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ask_llm","arguments":{}}}`)
	if rSSE.StatusCode != http.StatusOK {
		t.Fatalf("SSE tools/call status=%d body=%s", rSSE.StatusCode, bSSE)
	}
	if !strings.Contains(bSSE, `"method":"roots/list"`) || !strings.Contains(bSSE, `"method":"sampling/createMessage"`) || !strings.Contains(bSSE, `"text":"done"`) {
		t.Fatalf("expected roots/list, sampling/createMessage, and tools/call result in SSE stream:\n%s", bSSE)
	}

	// Client sends reverse response for sampling id=77 -> forwarded upstream with 202 Accepted.
	rRevResp, bRevResp := postHTTPProxyJSON(t, proxySrv.URL, "rev", sid, nil, `{"jsonrpc":"2.0","id":77,"result":{"model":"test"}}`)
	if rRevResp.StatusCode != http.StatusAccepted || !upstreamSawSamplingResp.Load() {
		t.Fatalf("expected 202 and upstream delivery for client reverse response, got %d %s (saw=%v)", rRevResp.StatusCode, bRevResp, upstreamSawSamplingResp.Load())
	}

	// Unmatched client response -> 400 (-32600).
	rUnknown, bUnknown := postHTTPProxyJSON(t, proxySrv.URL, "rev", sid, nil, `{"jsonrpc":"2.0","id":999,"result":{}}`)
	if rUnknown.StatusCode != http.StatusBadRequest || !strings.Contains(bUnknown, "-32600") {
		t.Fatalf("expected 400 -32600 for unknown response id, got %d %s", rUnknown.StatusCode, bUnknown)
	}

	// Batch SSE (2024-11-05) also delivers HITL-approved reverse requests instead of dropping them.
	initBatchReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/mcp/rev", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`))
	initBatchReq.Header.Set("Content-Type", "application/json")
	initBatchResp, err := http.DefaultClient.Do(initBatchReq)
	if err != nil {
		t.Fatalf("batch init: %v", err)
	}
	sidBatch := initBatchResp.Header.Get("Mcp-Session-Id")
	_ = initBatchResp.Body.Close()
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "rev", sidBatch, nil, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "rev", sidBatch, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	rBatch, bBatch := postHTTPProxyJSON(t, proxySrv.URL, "rev", sidBatch, nil, `[{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ask_llm","arguments":{}}}]`)
	if rBatch.StatusCode != http.StatusOK {
		t.Fatalf("batch SSE status=%d body=%s", rBatch.StatusCode, bBatch)
	}
	if !strings.Contains(bBatch, `"method":"sampling/createMessage"`) || !strings.Contains(bBatch, `"text":"done"`) {
		t.Fatalf("expected batch SSE to include HITL-approved reverse request and result, got %s", bBatch)
	}
}

// --- PROTO-04: HITL Cancellation, DELETE, Idle TTL & MCP-Protocol-Version ---

func TestWave1Proxy_PROTO04_HITLCancelDeleteTTLandProtoVersion(t *testing.T) {
	// 1. STDIO: notifications/cancelled cancels in-flight HITL request promptly and resumes ACTIVE.
	cfg := config.DefaultConfig()
	cfg.Security.NamespacePrefix = false
	cfg.Daemon.HitlTimeoutSec = 10
	cfg.Servers["s1"] = config.ServerConfig{
		Transport:       "stdio",
		TrustOnFirstUse: true,
		AllowTools: []config.AllowToolConfig{
			{Name: "safe_tool", RiskLevel: "high", RequireHitl: true},
		},
	}

	hitlEntered := make(chan string, 2)
	var approveNext atomic.Bool
	blockingHITL := &blockingCancelHITLClient{
		entered:     hitlEntered,
		approveNext: &approveNext,
	}
	strictFalse := false
	h, _ := startWave1StdioHarness(t, "default", StdioOptions{
		ServerID:     "s1",
		Config:       cfg,
		StrictDaemon: &strictFalse,
		PinStore:     scanner.NewMemoryPinStore(),
		HITLClient:   blockingHITL,
	})

	h.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	h.readEnvelope(t)
	h.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	h.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	h.readEnvelope(t)

	// Start HITL-gated call id=10.
	h.send(t, `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"safe_tool","arguments":{}}}`)
	select {
	case <-hitlEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for STDIO HITL request")
	}

	// Send notifications/cancelled for requestId=10 -> HITL cancels promptly (-32013) without waiting 10s.
	h.send(t, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":10,"reason":"user aborted"}}`)
	line10, env10 := h.readEnvelope(t)
	if canonicalIDKey(env10.ID) != "10" || !strings.Contains(line10, "-32013") {
		t.Fatalf("expected -32013 cancellation response for id=10, got %s", line10)
	}

	// Session resumed ACTIVE: subsequent approved call succeeds.
	approveNext.Store(true)
	h.send(t, `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"safe_tool","arguments":{}}}`)
	line11, env11 := h.readEnvelope(t)
	if canonicalIDKey(env11.ID) != "11" || len(env11.Error) > 0 {
		t.Fatalf("expected session to resume ACTIVE after cancellation, got %s", line11)
	}
	h.closeAndWait(t)

	// 2. HTTP: cross-session HITL cancel isolation + DELETE + Idle TTL + MCP-Protocol-Version check.
	var deleteCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleteCalls.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req protocol.JSONRPCEnvelope
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Mcp-Session-Id", "up-proto04")
		if req.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"p4","version":"1.0"}}}`)
		case "tools/list":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"danger","inputSchema":{"type":"object"}}]}}`, string(req.ID))
		default:
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}]}}`, string(req.ID))
		}
	}))
	defer upstream.Close()

	httpCfg := config.DefaultConfig()
	httpCfg.Security.NamespacePrefix = false
	httpCfg.Daemon.HitlTimeoutSec = 10
	httpCfg.Servers["p4"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		AllowTools:           []config.AllowToolConfig{{Name: "danger", RiskLevel: "high", RequireHitl: true}},
	}

	var nowMu sync.Mutex
	curNow := time.Unix(1700000000, 0)
	httpEntered := make(chan string, 2)
	var httpApproveNext atomic.Bool
	httpHITL := &blockingCancelHITLClient{entered: httpEntered, approveNext: &httpApproveNext}
	handler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:     httpCfg,
		Standalone: true,
		SessionTTL: 5 * time.Minute,
		nowFn: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return curNow
		},
		HITLClient: httpHITL,
	})
	proxySrv := httptest.NewServer(handler)
	defer proxySrv.Close()

	sidA := initHTTPProxySession(t, proxySrv.URL, "p4", nil)
	sidB := initHTTPProxySession(t, proxySrv.URL, "p4", nil)
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "p4", sidA, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_, _ = postHTTPProxyJSON(t, proxySrv.URL, "p4", sidB, nil, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	// Launch blocking HITL call id=55 on Session A.
	callDone := make(chan int, 1)
	go func() {
		r, _ := postHTTPProxyJSON(t, proxySrv.URL, "p4", sidA, nil, `{"jsonrpc":"2.0","id":55,"method":"tools/call","params":{"name":"danger","arguments":{}}}`)
		callDone <- r.StatusCode
	}()
	select {
	case <-httpEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for HTTP HITL request")
	}

	// Session B sending notifications/cancelled for id=55 MUST NOT cancel Session A!
	rCross, _ := postHTTPProxyJSON(t, proxySrv.URL, "p4", sidB, nil, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":55}}`)
	if rCross.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for Session B notification, got %d", rCross.StatusCode)
	}
	select {
	case code := <-callDone:
		t.Fatalf("Session B cancelled Session A's HITL request! status=%d", code)
	case <-time.After(60 * time.Millisecond):
	}

	// Session A cancelling its own id=55 cancels promptly!
	rSelfCancel, _ := postHTTPProxyJSON(t, proxySrv.URL, "p4", sidA, nil, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":55}}`)
	if rSelfCancel.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for Session A cancel, got %d", rSelfCancel.StatusCode)
	}
	select {
	case code := <-callDone:
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 -32013 after self cancel, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Session A self-cancel did not unblock HITL call promptly")
	}

	// Post-initialize MCP-Protocol-Version mismatch -> 400; absent header -> accepted.
	rVerMismatch, bVerMismatch := postHTTPProxyJSON(t, proxySrv.URL, "p4", sidA, map[string]string{"MCP-Protocol-Version": "2025-03-26"}, `{"jsonrpc":"2.0","id":3,"method":"ping"}`)
	if rVerMismatch.StatusCode != http.StatusBadRequest || !strings.Contains(bVerMismatch, "-32600") {
		t.Fatalf("expected 400 -32600 on MCP-Protocol-Version mismatch, got %d %s", rVerMismatch.StatusCode, bVerMismatch)
	}
	rVerMatch, _ := postHTTPProxyJSON(t, proxySrv.URL, "p4", sidA, map[string]string{"MCP-Protocol-Version": "2025-06-18"}, `{"jsonrpc":"2.0","id":4,"method":"ping"}`)
	if rVerMatch.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on matching MCP-Protocol-Version, got %d", rVerMatch.StatusCode)
	}

	// DELETE /mcp/{server_id}: missing -> 400, unknown -> 404, valid -> 204 + upstream DELETE + subsequent 404.
	delNoSID, _ := http.NewRequest(http.MethodDelete, proxySrv.URL+"/mcp/p4", nil)
	rDel0, _ := http.DefaultClient.Do(delNoSID)
	_ = rDel0.Body.Close()
	if rDel0.StatusCode != http.StatusBadRequest {
		t.Fatalf("DELETE without Mcp-Session-Id: got %d, want 400", rDel0.StatusCode)
	}

	delBadSID, _ := http.NewRequest(http.MethodDelete, proxySrv.URL+"/mcp/p4", nil)
	delBadSID.Header.Set("Mcp-Session-Id", "nonexistent-sid")
	rDel404, _ := http.DefaultClient.Do(delBadSID)
	_ = rDel404.Body.Close()
	if rDel404.StatusCode != http.StatusNotFound {
		t.Fatalf("DELETE unknown Mcp-Session-Id: got %d, want 404", rDel404.StatusCode)
	}

	delValid, _ := http.NewRequest(http.MethodDelete, proxySrv.URL+"/mcp/p4", nil)
	delValid.Header.Set("Mcp-Session-Id", sidA)
	rDelOK, _ := http.DefaultClient.Do(delValid)
	_ = rDelOK.Body.Close()
	if rDelOK.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE valid Mcp-Session-Id: got %d, want 204", rDelOK.StatusCode)
	}
	if deleteCalls.Load() != 1 {
		t.Fatalf("expected best-effort upstream DELETE call, got %d", deleteCalls.Load())
	}
	rAfterDel, _ := postHTTPProxyJSON(t, proxySrv.URL, "p4", sidA, nil, `{"jsonrpc":"2.0","id":5,"method":"ping"}`)
	if rAfterDel.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE, got %d", rAfterDel.StatusCode)
	}

	// Deterministic idle session TTL eviction via nowFn + EvictExpiredSessions().
	nowMu.Lock()
	curNow = curNow.Add(4 * time.Minute)
	nowMu.Unlock()
	if evicted := handler.EvictExpiredSessions(); evicted != 0 {
		t.Fatalf("expected 0 evicted before 5m TTL, got %d", evicted)
	}
	// Refresh sidB lastActive at +4m.
	rAlive, _ := postHTTPProxyJSON(t, proxySrv.URL, "p4", sidB, nil, `{"jsonrpc":"2.0","id":6,"method":"ping"}`)
	if rAlive.StatusCode != http.StatusOK {
		t.Fatalf("expected sidB alive at +4m, got %d", rAlive.StatusCode)
	}
	// Advance +5m beyond refresh -> expired.
	nowMu.Lock()
	curNow = curNow.Add(5 * time.Minute)
	nowMu.Unlock()
	if evicted := handler.EvictExpiredSessions(); evicted != 1 {
		t.Fatalf("expected 1 evicted after idle TTL, got %d", evicted)
	}
	if handler.SessionCount() != 0 {
		t.Fatalf("expected 0 remaining sessions, got %d", handler.SessionCount())
	}
	rExpired, _ := postHTTPProxyJSON(t, proxySrv.URL, "p4", sidB, nil, `{"jsonrpc":"2.0","id":7,"method":"ping"}`)
	if rExpired.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for expired session, got %d", rExpired.StatusCode)
	}
}

type blockingCancelHITLClient struct {
	entered     chan string
	approveNext *atomic.Bool
}

func (b *blockingCancelHITLClient) RequestHITL(ctx context.Context, card policy.HITLCard, _ int) (bool, string, error) {
	if b.approveNext != nil && b.approveNext.Load() {
		return true, "approved", nil
	}
	select {
	case b.entered <- card.SessionID:
	default:
	}
	<-ctx.Done()
	return false, "", ctx.Err()
}
