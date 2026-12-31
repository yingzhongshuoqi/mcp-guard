package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

func TestTop_HelpUsageAndUnreachableDaemon(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")
	t.Setenv("WARDCAGE_LANG", "en")

	for _, helpArgs := range [][]string{{"help", "top"}, {"top", "--help"}} {
		var out, errBuf bytes.Buffer
		if code := run(helpArgs, nil, &out, &errBuf); code != 0 {
			t.Fatalf("run(%v): exit=%d stderr=%q", helpArgs, code, errBuf.String())
		}
		if out.Len() == 0 || errBuf.Len() != 0 {
			t.Fatalf("run(%v): unexpected output out=%q err=%q", helpArgs, out.String(), errBuf.String())
		}
	}

	for _, badArgs := range [][]string{
		{"top", "--interval", "0s"},
		{"top", "--interval", "-100ms"},
		{"top", "--lang", "de"},
		{"top", "extra-pos"},
	} {
		var out, errBuf bytes.Buffer
		if code := run(badArgs, nil, &out, &errBuf); code != 2 {
			t.Fatalf("run(%v): expected exit 2, got %d (out=%q err=%q)", badArgs, code, out.String(), errBuf.String())
		}
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"top", "--state-dir", stateDir, "--once"}, nil, &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected non-zero exit when daemon is unreachable, stdout=%q", out.String())
	}
	if out.Len() != 0 || errBuf.Len() == 0 {
		t.Fatalf("expected empty stdout and diagnostic stderr, out=%q err=%q", out.String(), errBuf.String())
	}
}

func TestTop_OnceJSONBilingualAndStreamQuit(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")
	t.Setenv("WARDCAGE_LANG", "en")

	cfgPath := filepath.Join(t.TempDir(), "wardcage.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\ndaemon:\n  listen: \"127.0.0.1:0\"\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	dCtx, dCancel := context.WithCancel(context.Background())
	var dOut, dErr syncBuffer
	dDone := make(chan int, 1)
	go func() {
		dDone <- runWithContext(dCtx, []string{"daemon", "--config", cfgPath, "--state-dir", stateDir}, strings.NewReader(""), &dOut, &dErr)
	}()
	defer func() {
		dCancel()
		if code := <-dDone; code != 0 {
			t.Logf("daemon exit=%d stderr=%s", code, dErr.String())
		}
	}()

	var client *ipc.Client
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		dialCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		c, err := ipc.Dial(dialCtx, stateDir)
		if err == nil {
			if _, perr := c.Ping(dialCtx); perr == nil {
				cancel()
				client = c
				break
			}
			_ = c.Close()
		}
		cancel()
		time.Sleep(25 * time.Millisecond)
	}
	if client == nil {
		t.Fatalf("daemon not ready: %s", dErr.String())
	}
	defer func() { _ = client.Close() }()

	ctx := context.Background()
	if _, err := client.RegisterPIDTree(ctx, 4242, 4242, "fs", "sess-top-cli"); err != nil {
		t.Fatalf("RegisterPIDTree: %v", err)
	}
	if _, err := client.SetSessionTaint(ctx, "sess-top-cli", policy.TaintUntrustedExternal, []string{"untrusted"}, "external read", false); err != nil {
		t.Fatalf("SetSessionTaint: %v", err)
	}
	if _, err := client.RecordAudit(ctx, ipc.AuditRecord{
		SessionID: "sess-top-cli", ServerID: "fs", ToolName: "read_file",
		Decision: store.DecisionAllow, RiskLevel: "low", LatencyUs: 10,
	}, true); err != nil {
		t.Fatalf("RecordAudit allow: %v", err)
	}
	if _, err := client.RecordAudit(ctx, ipc.AuditRecord{
		SessionID: "sess-top-cli", ServerID: "fs", ToolName: "shell_exec",
		Decision: store.DecisionDeny, ErrorCode: protocol.ErrTaintFlowBlocked, RiskLevel: "high", LatencyUs: 20,
	}, true); err != nil {
		t.Fatalf("RecordAudit taint block: %v", err)
	}

	// 1. Plain EN `--once`
	var enOut, enErr bytes.Buffer
	if code := run([]string{"top", "--state-dir", stateDir, "--once"}, nil, &enOut, &enErr); code != 0 {
		t.Fatalf("top --once failed (%d): %s", code, enErr.String())
	}
	assertNoControlTokenLeak(t, enOut.String())
	for _, want := range []string{"WardCage Top", "RUNNING", "requests_total=2", "taint_blocks=1", "tainted_sessions=1", "4242", "fs"} {
		if !strings.Contains(enOut.String(), want) {
			t.Fatalf("top --once EN missing %q:\n%s", want, enOut.String())
		}
	}

	// 2. ZH `--once`
	var zhOut, zhErr bytes.Buffer
	if code := run([]string{"top", "--state-dir", stateDir, "--lang", "zh", "--once"}, nil, &zhOut, &zhErr); code != 0 {
		t.Fatalf("top --lang zh --once failed (%d): %s", code, zhErr.String())
	}
	assertNoControlTokenLeak(t, zhOut.String())
	for _, want := range []string{"运行时长", "污点拦截=1", "fs"} {
		if !strings.Contains(zhOut.String(), want) {
			t.Fatalf("top --lang zh --once missing %q:\n%s", want, zhOut.String())
		}
	}

	// 3. `--once --json`
	var jsonOut, jsonErr bytes.Buffer
	if code := run([]string{"top", "--state-dir", stateDir, "--once", "--json"}, nil, &jsonOut, &jsonErr); code != 0 {
		t.Fatalf("top --once --json failed (%d): %s", code, jsonErr.String())
	}
	assertNoControlTokenLeak(t, jsonOut.String())
	var frame topJSONFrame
	if err := json.Unmarshal(jsonOut.Bytes(), &frame); err != nil {
		t.Fatalf("unmarshal top --once --json %q: %v", jsonOut.String(), err)
	}
	if frame.DaemonPID <= 0 || frame.Killed || len(frame.ActiveTrees) != 1 || frame.ActiveTrees[0].ServerID != "fs" {
		t.Fatalf("unexpected top JSON snapshot: %+v", frame)
	}
	if frame.RequestsTotal != 2 || frame.TaintBlocksTotal != 1 || frame.ActiveTaintedSessions != 1 {
		t.Fatalf("unexpected top JSON counters: %+v", frame)
	}

	// 4. Streaming NDJSON with `--interval 20ms --json` and clean `'q'` quit via io.Pipe.
	pr, pw := io.Pipe()
	var streamOut, streamErr syncBuffer
	streamDone := make(chan int, 1)
	streamCtx, streamCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer streamCancel()

	go func() {
		streamDone <- runWithArgv0(streamCtx, "wardcage", []string{"top", "--state-dir", stateDir, "--interval", "20ms", "--json"}, pr, &streamOut, &streamErr)
	}()

	waitLines := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitLines) {
		lines := strings.Split(strings.TrimSpace(streamOut.String()), "\n")
		if len(lines) >= 2 && lines[0] != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, _ = pw.Write([]byte("q"))
	_ = pw.Close()

	select {
	case code := <-streamDone:
		if code != 0 {
			t.Fatalf("streaming top exited %d: stderr=%s", code, streamErr.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("streaming top did not exit cleanly after 'q'")
	}

	assertNoControlTokenLeak(t, streamOut.String())
	lines := strings.Split(strings.TrimSpace(streamOut.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected >= 2 NDJSON lines before quit, got %d (%q)", len(lines), streamOut.String())
	}
	var streamedFrame topJSONFrame
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &streamedFrame); err != nil {
		t.Fatalf("unmarshal streamed NDJSON line %q: %v", lines[len(lines)-1], err)
	}
}

func TestRunProxy_MCPAuthTokenFailClosedAndAuth(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")

	// 1. Unset env: token fails closed before starting HTTP listener.
	badCfgPath := filepath.Join(t.TempDir(), "bad_proxy.yaml")
	badYAML := `version: 1
daemon:
  listen: "127.0.0.1:0"
  mcp_auth_token: "env:WARDCAGE_DEFINITELY_UNSET_PROXY_TOKEN"
`
	if err := os.WriteFile(badCfgPath, []byte(badYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	var badOut, badErr bytes.Buffer
	if code := run([]string{"proxy", "--standalone", "--config", badCfgPath, "--state-dir", stateDir}, nil, &badOut, &badErr); code == 0 {
		t.Fatalf("expected proxy to fail closed on unset mcp_auth_token env, got exit 0")
	}
	if !strings.Contains(badErr.String(), "mcp_auth_token") {
		t.Fatalf("expected stderr to mention mcp_auth_token, got %q", badErr.String())
	}

	// 2. Valid env: token is wired into proxy.HTTPProxyOptions.MCPAuthToken and enforced.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(body, &req)
		w.Header().Set("Content-Type", "application/json")
		resp, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(req.ID),
			"result": map[string]any{
				"protocolVersion": "2025-06-18",
				"capabilities":    map[string]any{},
				"serverInfo":      map[string]any{"name": "up", "version": "1.0"},
			},
		})
		_, _ = w.Write(resp)
	}))
	defer upstream.Close()

	const proxyToken = "wc-proxy-tok-" + "9876543210"
	t.Setenv("WARDCAGE_TEST_PROXY_GW_TOKEN", proxyToken)

	cfgPath := filepath.Join(t.TempDir(), "proxy.yaml")
	cfgYAML := fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  mcp_auth_token: "env:WARDCAGE_TEST_PROXY_GW_TOKEN"
servers:
  mock_srv:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
    trust_on_first_use: true
`, upstream.URL)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	pCtx, pCancel := context.WithCancel(context.Background())
	var pOut, pErr syncBuffer
	pDone := make(chan int, 1)
	go func() {
		pDone <- runWithContext(pCtx, []string{"proxy", "--standalone", "--config", cfgPath, "--state-dir", stateDir, "--listen", "127.0.0.1:0"}, strings.NewReader(""), &pOut, &pErr)
	}()
	defer func() {
		pCancel()
		<-pDone
	}()

	var proxyBaseURL string
	const listenPrefix = "wardcage proxy listening on "
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s := pErr.String()
		if idx := strings.Index(s, listenPrefix); idx >= 0 {
			rest := s[idx+len(listenPrefix):]
			if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
				proxyBaseURL = "http://" + strings.TrimSpace(rest[:nl])
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if proxyBaseURL == "" {
		t.Fatalf("proxy not ready: %s", pErr.String())
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
	unauthResp, err := http.Post(proxyBaseURL+"/mcp/mock_srv", "application/json", strings.NewReader(initBody))
	if err != nil {
		t.Fatalf("unauth POST: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token, got %d", unauthResp.StatusCode)
	}

	authReq, _ := http.NewRequest(http.MethodPost, proxyBaseURL+"/mcp/mock_srv", strings.NewReader(initBody))
	authReq.Header.Set("Content-Type", "application/json")
	authReq.Header.Set("Authorization", "Bearer "+proxyToken)
	authResp, err := http.DefaultClient.Do(authReq)
	if err != nil {
		t.Fatalf("auth POST: %v", err)
	}
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with Bearer token, got %d", authResp.StatusCode)
	}
}
