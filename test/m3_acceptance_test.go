package m0_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/daemon"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/proxy"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
	"github.com/yingzhongshuoqi/wardcage/internal/taint"
	"github.com/yingzhongshuoqi/wardcage/internal/testutil"
	_ "modernc.org/sqlite"
)

// TestHelperProcessM3 acts as a pure-Go mock STDIO MCP server when EnvMockStdioHelper == "m3_accept".
func TestHelperProcessM3(t *testing.T) {
	if os.Getenv(testutil.EnvMockStdioHelper) != "m3_accept" {
		return
	}
	var opts testutil.MockM3StdioOptions
	if raw := os.Getenv(testutil.EnvMockStdioOpts); raw != "" {
		_ = json.Unmarshal([]byte(raw), &opts)
	}
	if err := testutil.RunMockM3StdioServer(os.Stdin, os.Stdout, opts); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "mock m3 stdio server error: %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func startM3StdioWrapCLI(
	t testing.TB,
	binPath string,
	wrapArgs []string,
	opts testutil.MockM3StdioOptions,
	extraEnv ...string,
) *testutil.WrapSession {
	t.Helper()
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	rawOpts, err := json.Marshal(opts)
	if err != nil {
		t.Fatalf("marshal MockM3StdioOptions: %v", err)
	}
	args := append(append([]string(nil), wrapArgs...), "--", testExe, "-test.run=^TestHelperProcessM3$")
	env := append([]string{
		testutil.EnvMockStdioHelper + "=m3_accept",
		testutil.EnvMockStdioOpts + "=" + string(rawOpts),
	}, extraEnv...)
	return testutil.StartWrapCLI(t, binPath, args, env)
}

func runCLICommand(t testing.TB, binPath, stateDir string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	testutil.ConfigureNoWindowCmd(cmd)
	if stateDir != "" {
		cmd.Env = append(os.Environ(), config.EnvStateDir+"="+stateDir)
	}
	var outBuf, errBuf testutil.SyncBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err == nil {
		return 0, outBuf.String(), errBuf.String()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), outBuf.String(), errBuf.String()
	}
	t.Fatalf("run %v failed unexpectedly: %v (stderr=%q)", args, err, errBuf.String())
	return 1, outBuf.String(), errBuf.String()
}

func postMCPWithClient(
	t testing.TB,
	client *http.Client,
	endpointURL string,
	mcpSessionID string,
	body string,
) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, endpointURL, strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest POST %s: %v", endpointURL, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if mcpSessionID != "" {
		req.Header.Set("Mcp-Session-Id", mcpSessionID)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", endpointURL, err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(b)
}

func initHTTPSession(t testing.TB, client *http.Client, endpointURL string) string {
	t.Helper()
	rInit, bInit := postMCPWithClient(t, client, endpointURL, "",
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"tasks":{}},"clientInfo":{"name":"m3-test","version":"1.0"}}}`)
	if rInit.StatusCode != http.StatusOK {
		t.Fatalf("HTTP initialize failed: %d %s", rInit.StatusCode, bInit)
	}
	sid := rInit.Header.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatalf("expected non-empty Mcp-Session-Id from %s", endpointURL)
	}
	rNotif, bNotif := postMCPWithClient(t, client, endpointURL, sid, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if rNotif.StatusCode != http.StatusAccepted && rNotif.StatusCode != http.StatusOK {
		t.Fatalf("HTTP notifications/initialized failed: %d %s", rNotif.StatusCode, bNotif)
	}
	rTL, bTL := postMCPWithClient(t, client, endpointURL, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if rTL.StatusCode != http.StatusOK {
		t.Fatalf("HTTP tools/list failed: %d %s", rTL.StatusCode, bTL)
	}
	return sid
}

func parsePromMetricValue(t testing.TB, metricsText, exactLinePrefix string) (uint64, bool) {
	t.Helper()
	for _, line := range strings.Split(metricsText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, exactLinePrefix+" ") {
			valStr := strings.TrimSpace(strings.TrimPrefix(trimmed, exactLinePrefix+" "))
			v, err := strconv.ParseUint(valStr, 10, 64)
			if err != nil {
				t.Fatalf("parse Prometheus counter %q from line %q: %v", exactLinePrefix, trimmed, err)
			}
			return v, true
		}
	}
	return 0, false
}

func assertJSONRPCEnvelopeError(t testing.TB, rawJSON string, wantCode int) {
	t.Helper()
	var env protocol.JSONRPCEnvelope
	if err := json.Unmarshal([]byte(rawJSON), &env); err != nil {
		t.Fatalf("unmarshal JSON-RPC envelope %q: %v", rawJSON, err)
	}
	testutil.AssertJSONRPCErrorCode(t, env, wantCode)
}

// TC-09: Cross-transport (<1ms HTTP <-> STDIO) two-phase sync taint, stale taint_epoch=0
// rejection, and fail-audited POST /api/v1/sessions/{id}/clear-taint.
func TestM3_TC09_CrossTransportTwoPhaseTaintAndClear(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "tc09_ledger.db")
	stdioCallLog := filepath.Join(t.TempDir(), "stdio_calls.log")

	upstream := testutil.NewMockM3HTTPServer(testutil.MockM3HTTPOptions{
		ServerName: "github-mock",
	})
	defer upstream.Close()

	cfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
security:
  default_action: deny
  namespace_prefix: false
  taint_policy:
    block_tags_when_tainted: ["shell_exec"]
    require_hitl_tags_when_tainted: ["write_fs", "network_egress"]
observability:
  sqlite_path: %q
  sqlite_synchronous: NORMAL
  audit_low_risk_flush_ms: 5
servers:
  github:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
    trust_on_first_use: true
    untrusted_source: true
    allow_tools:
      - name: fetch_issue
        risk_level: low
        tags: ["untrusted_read"]
      - name: run_cmd
        risk_level: high
        tags: ["shell_exec"]
  shell_srv:
    transport: stdio
    trust_on_first_use: true
    untrusted_source: true
    allow_tools:
      - name: fetch_issue
        risk_level: low
        tags: ["untrusted_read"]
      - name: run_cmd
        risk_level: high
        tags: ["shell_exec"]
`, dbPath, upstream.URL()))

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}

	d, baseURL, token := testutil.StartM3DaemonWithProxy(t, daemon.Options{
		Config:   cfg,
		StateDir: stateDir,
	}, nil)

	httpClient := testutil.KeepAliveHTTPClient(5 * time.Second)
	const sessionKey = "tc09-cross-sess"
	unifiedSessionID := proxy.DeriveSessionID(sessionKey, "", 0, "")

	// 1. Initialize HTTP proxy and STDIO wrap on the exact same session_key.
	mcpSID := initHTTPSession(t, httpClient, baseURL+"/mcp/github?session_key="+sessionKey)

	ws := startM3StdioWrapCLI(t, binPath, []string{
		"--strict-daemon",
		"--config", cfgPath,
		"--state-dir", stateDir,
		"--server-id", "shell_srv",
		"--session-key", sessionKey,
	}, testutil.MockM3StdioOptions{
		ServerName:  "shell_srv",
		CallLogFile: stdioCallLog,
	})
	ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)
	ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_, envTL := ws.ReadEnvelope(t, 5*time.Second)
	if len(envTL.Error) != 0 {
		t.Fatalf("STDIO tools/list failed: %s", string(envTL.Error))
	}

	// 2. Untrusted read on HTTP proxy -> fenced response + Phase A ACK sets TAINT_UNTRUSTED_EXTERNAL (epoch=1).
	rFetch, bFetch := postMCPWithClient(t, httpClient, baseURL+"/mcp/github", mcpSID,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fetch_issue","arguments":{}}}`)
	// Immediately (<1ms) trigger shell_exec on the OTHER transport (STDIO wrap) before any sleep.
	ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_cmd","arguments":{}}}`)

	if rFetch.StatusCode != http.StatusOK {
		t.Fatalf("HTTP fetch_issue failed: %d %s", rFetch.StatusCode, bFetch)
	}
	if !strings.Contains(bFetch, `[MCP_UNTRUSTED_DATA server=\"github\" tool=\"fetch_issue\"]`) {
		t.Fatalf("expected untrusted fence in HTTP response, got: %s", bFetch)
	}
	if !strings.Contains(bFetch, `[\\u002fMCP_UNTRUSTED_DATA]`) {
		t.Fatalf("expected escaped closing tag in HTTP response, got: %s", bFetch)
	}

	_, envShell := ws.ReadEnvelope(t, 5*time.Second)
	testutil.AssertJSONRPCErrorCode(t, envShell, protocol.ErrTaintFlowBlocked)

	if _, statErr := os.Stat(stdioCallLog); !errors.Is(statErr, os.ErrNotExist) {
		rawLog, _ := os.ReadFile(stdioCallLog)
		t.Fatalf("shell_srv downstream MUST NOT execute when tainted, call log=%q", string(rawLog))
	}

	// Verify GET /api/v1/sessions/{id}/taint reflects epoch=1 & TAINT_UNTRUSTED_EXTERNAL.
	rTaintGet, bTaintGet := httpJSON(t, http.MethodGet, baseURL+"/api/v1/sessions/"+unifiedSessionID+"/taint", map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if rTaintGet.StatusCode != http.StatusOK {
		t.Fatalf("GET taint failed: %d %s", rTaintGet.StatusCode, bTaintGet)
	}
	var tsAfterFetch struct {
		SessionID    string   `json:"session_id"`
		TaintFlags   uint32   `json:"taint_flags"`
		ActiveTaints []string `json:"active_taints"`
		TaintEpoch   int64    `json:"taint_epoch"`
	}
	if err := json.Unmarshal([]byte(bTaintGet), &tsAfterFetch); err != nil {
		t.Fatalf("unmarshal taint state: %v (%s)", err, bTaintGet)
	}
	if tsAfterFetch.TaintFlags != taint.TaintUntrustedExternal || tsAfterFetch.TaintEpoch != 1 {
		t.Fatalf("expected taint_flags=1 taint_epoch=1, got %+v", tsAfterFetch)
	}

	// 3. Verify stale taint_epoch=0 broadcast is rejected by taint.LocalTaintCache.
	localCache := taint.NewLocalTaintCache()
	if !localCache.ApplyUpdate(taint.Snapshot{
		SessionID:    unifiedSessionID,
		TaintFlags:   tsAfterFetch.TaintFlags,
		ActiveTaints: tsAfterFetch.ActiveTaints,
		TaintEpoch:   tsAfterFetch.TaintEpoch,
	}) {
		t.Fatal("expected epoch=1 ApplyUpdate to succeed")
	}
	if localCache.ApplyUpdate(taint.Snapshot{
		SessionID:  unifiedSessionID,
		TaintFlags: 0,
		TaintEpoch: 0,
	}) {
		t.Fatal("expected stale taint_epoch=0 ApplyUpdate to be rejected")
	}
	snap, ok := localCache.Get(unifiedSessionID)
	if !ok || snap.TaintEpoch != 1 || snap.TaintFlags != taint.TaintUntrustedExternal {
		t.Fatalf("stale update corrupted LocalTaintCache: %+v ok=%v", snap, ok)
	}

	// 4. Reverse direction (<1ms STDIO -> HTTP): untrusted STDIO read immediately blocks HTTP shell_exec.
	const revKey = "tc09-cross-rev"
	wsRev := startM3StdioWrapCLI(t, binPath, []string{
		"--strict-daemon",
		"--config", cfgPath,
		"--state-dir", stateDir,
		"--server-id", "shell_srv",
		"--session-key", revKey,
	}, testutil.MockM3StdioOptions{ServerName: "shell_srv"})
	wsRev.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
	_, _ = wsRev.ReadEnvelope(t, 5*time.Second)
	wsRev.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	wsRev.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_, _ = wsRev.ReadEnvelope(t, 5*time.Second)
	revHTTPSid := initHTTPSession(t, httpClient, baseURL+"/mcp/github?session_key="+revKey)

	upstream.ResetCalls()
	wsRev.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fetch_issue","arguments":{}}}`)
	lineRev, envRev := wsRev.ReadEnvelope(t, 5*time.Second)
	if len(envRev.Error) != 0 || !strings.Contains(lineRev, "[MCP_UNTRUSTED_DATA") {
		t.Fatalf("expected fenced STDIO fetch_issue response, got %s", lineRev)
	}
	// Immediately (<1ms) invoke shell_exec on HTTP transport.
	_, bHTTPShell := postMCPWithClient(t, httpClient, baseURL+"/mcp/github", revHTTPSid,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_cmd","arguments":{}}}`)
	assertJSONRPCEnvelopeError(t, bHTTPShell, protocol.ErrTaintFlowBlocked)
	if upstream.ToolCallCount() != 0 {
		t.Fatalf("HTTP upstream MUST NOT execute shell_exec when tainted via STDIO, got %d calls", upstream.ToolCallCount())
	}
	wsRev.CloseAndWait(t, 5*time.Second)

	// 5. Out-of-band clear-taint validation: missing/false confirm -> 400; valid confirm -> 200 (epoch=2).
	for _, badBody := range []string{
		`{"reason":"verified clean"}`,
		`{"reason":"verified clean","confirm":false}`,
		`{"reason":"   ","confirm":true}`,
	} {
		rBad, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/sessions/"+unifiedSessionID+"/clear-taint", map[string]string{
			"Authorization": "Bearer " + token,
		}, badBody)
		if rBad.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for clear-taint %s, got %d", badBody, rBad.StatusCode)
		}
	}

	rClear, bClear := httpJSON(t, http.MethodPost, baseURL+"/api/v1/sessions/"+unifiedSessionID+"/clear-taint", map[string]string{
		"Authorization": "Bearer " + token,
	}, `{"reason":"verified clean","confirm":true}`)
	if rClear.StatusCode != http.StatusOK {
		t.Fatalf("POST clear-taint failed: %d %s", rClear.StatusCode, bClear)
	}
	var tsCleared struct {
		TaintFlags   uint32   `json:"taint_flags"`
		ActiveTaints []string `json:"active_taints"`
		TaintEpoch   int64    `json:"taint_epoch"`
	}
	if err := json.Unmarshal([]byte(bClear), &tsCleared); err != nil {
		t.Fatalf("unmarshal cleared state: %v (%s)", err, bClear)
	}
	if tsCleared.TaintEpoch != 2 || tsCleared.TaintFlags != 0 || len(tsCleared.ActiveTaints) != 0 {
		t.Fatalf("expected taint_epoch=2 taint_flags=0 active_taints=[], got %+v", tsCleared)
	}

	rGetCleared, bGetCleared := httpJSON(t, http.MethodGet, baseURL+"/api/v1/sessions/"+unifiedSessionID+"/taint", map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if rGetCleared.StatusCode != http.StatusOK {
		t.Fatalf("GET taint after clear failed: %d %s", rGetCleared.StatusCode, bGetCleared)
	}
	var tsGetCleared struct {
		TaintFlags uint32 `json:"taint_flags"`
		TaintEpoch int64  `json:"taint_epoch"`
	}
	_ = json.Unmarshal([]byte(bGetCleared), &tsGetCleared)
	if tsGetCleared.TaintEpoch != 2 || tsGetCleared.TaintFlags != 0 {
		t.Fatalf("GET taint after clear mismatch: %+v", tsGetCleared)
	}

	ws.CloseAndWait(t, 5*time.Second)

	// Drain daemon cleanly and verify TAINT_CLEARED + hash chain integrity.
	if err := d.Close(); err != nil {
		t.Fatalf("daemon.Close: %v", err)
	}

	code, vOut, vErr := runCLICommand(t, binPath, stateDir, "audit", "verify", "--db", dbPath)
	if code != 0 {
		t.Fatalf("audit verify --db failed (%d): %s", code, vErr)
	}
	if !strings.Contains(vOut, `"valid":true`) {
		t.Fatalf("unexpected audit verify output: %s", vOut)
	}

	ro, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("store.OpenReadOnly: %v", err)
	}
	defer func() { _ = ro.Close() }()
	var exported strings.Builder
	if _, err := store.ExportAuditJSONL(context.Background(), ro, &exported); err != nil {
		t.Fatalf("ExportAuditJSONL: %v", err)
	}
	if !strings.Contains(exported.String(), `"decision":"TAINT_CLEARED"`) {
		t.Fatalf("audit_ledger missing TAINT_CLEARED entry:\n%s", exported.String())
	}
}

// TC-10: Shared WAL group-commit across 25+ concurrent mixed calls, integer latency_us export,
// CLI audit verify --db / --jsonl, and exact sequence tamper pinpointing.
func TestM3_TC10_AuditHashChainGroupCommitAndVerify(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "tc10_ledger.db")

	upstream := testutil.NewMockM3HTTPServer(testutil.MockM3HTTPOptions{ServerName: "tc10-up"})
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Daemon.StrictDaemon = true
	cfg.Security.NamespacePrefix = false
	cfg.Observability.SQLitePath = dbPath
	cfg.Observability.AuditLowRiskFlushMs = 10
	cfg.Servers["tc10"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL(),
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		AllowTools: []config.AllowToolConfig{
			{Name: "read_note", RiskLevel: "low"},
			{Name: "write_note", RiskLevel: "medium"},
		},
	}

	d, baseURL, _ := testutil.StartM3DaemonWithProxy(t, daemon.Options{
		Config:   cfg,
		StateDir: stateDir,
	}, nil)

	httpClient := testutil.KeepAliveHTTPClient(5 * time.Second)
	defer httpClient.CloseIdleConnections()
	mcpSID := initHTTPSession(t, httpClient, baseURL+"/mcp/tc10")

	// Execute 30 concurrent mixed calls: low-risk async + medium-risk shared WAL group-commit + denied calls.
	const totalCalls = 30
	var wg sync.WaitGroup
	errCh := make(chan error, totalCalls)
	for i := 0; i < totalCalls; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tool := "read_note"
			wantErr := false
			switch idx % 3 {
			case 1:
				tool = "write_note" // medium-risk sync shared WAL group-commit
			case 2:
				tool = "forbidden_tool" // DENY sync
				wantErr = true
			}
			body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":{"idx":%d}}}`, 100+idx, tool, idx)
			req, rerr := http.NewRequest(http.MethodPost, baseURL+"/mcp/tc10", strings.NewReader(body))
			if rerr != nil {
				errCh <- rerr
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Mcp-Session-Id", mcpSID)
			resp, derr := httpClient.Do(req)
			if derr != nil {
				errCh <- derr
				return
			}
			respBytes, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if !wantErr && resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("call %d (%s) status=%d body=%s", idx, tool, resp.StatusCode, string(respBytes))
			}
			if wantErr && !strings.Contains(string(respBytes), "-32012") {
				errCh <- fmt.Errorf("call %d (%s) expected -32012, got %d %s", idx, tool, resp.StatusCode, string(respBytes))
			}
		}(i)
	}
	wg.Wait()
	httpClient.CloseIdleConnections()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	// Drain all pending async and sync rows cleanly.
	if err := d.Close(); err != nil {
		t.Fatalf("daemon.Close: %v", err)
	}

	// 1. wardcage audit verify --db <db> -> exit 0, exact count = 30, 64-hex tail hash.
	code, vOut, vErr := runCLICommand(t, binPath, stateDir, "audit", "verify", "--db", dbPath)
	if code != 0 {
		t.Fatalf("audit verify --db failed (%d): %s", code, vErr)
	}
	var verifySummary struct {
		Status   string `json:"status"`
		Valid    bool   `json:"valid"`
		Count    int64  `json:"count"`
		TailSeq  int64  `json:"tail_seq"`
		TailHash string `json:"tail_hash"`
	}
	if err := json.Unmarshal([]byte(vOut), &verifySummary); err != nil {
		t.Fatalf("unmarshal audit verify output %q: %v", vOut, err)
	}
	if !verifySummary.Valid || verifySummary.Count != totalCalls || verifySummary.TailSeq != totalCalls || len(verifySummary.TailHash) != 64 {
		t.Fatalf("unexpected verify summary: %+v", verifySummary)
	}

	// 2. wardcage audit export --jsonl <path> -> integer latency_us, zero floats.
	jsonlPath := filepath.Join(t.TempDir(), "tc10_audit.jsonl")
	code, expOut, expErr := runCLICommand(t, binPath, stateDir, "audit", "export", "--db", dbPath, "--jsonl", jsonlPath)
	if code != 0 {
		t.Fatalf("audit export failed (%d): %s", code, expErr)
	}
	if !strings.Contains(expOut, fmt.Sprintf(`"exported":%d`, totalCalls)) {
		t.Fatalf("unexpected export output: %s", expOut)
	}

	rawJSONL, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read exported JSONL: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawJSONL)), "\n")
	if len(lines) != totalCalls {
		t.Fatalf("expected %d JSONL lines, got %d", totalCalls, len(lines))
	}
	for i, line := range lines {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i+1, err)
		}
		lat := strings.TrimSpace(string(obj["latency_us"]))
		if lat == "" || strings.ContainsAny(lat, ".eE") {
			t.Fatalf("line %d latency_us is not pure integer: %q", i+1, lat)
		}
		if _, perr := strconv.ParseInt(lat, 10, 64); perr != nil {
			t.Fatalf("line %d latency_us parse error: %v (%q)", i+1, perr, lat)
		}
	}

	// 3. wardcage audit verify --jsonl <path> -> PASS; --db + --jsonl together -> exit 2.
	code, jOut, jErr := runCLICommand(t, binPath, stateDir, "audit", "verify", "--jsonl", jsonlPath)
	if code != 0 || !strings.Contains(jOut, verifySummary.TailHash) {
		t.Fatalf("audit verify --jsonl failed (%d): out=%q err=%q", code, jOut, jErr)
	}

	codeBoth, _, errBoth := runCLICommand(t, binPath, stateDir, "audit", "verify", "--db", dbPath, "--jsonl", jsonlPath)
	if codeBoth != 2 {
		t.Fatalf("expected exit 2 when passing --db and --jsonl together, got %d (%q)", codeBoth, errBoth)
	}

	// 4. Tamper SQLite seq=13 on a copy -> non-zero exit pinpointing seq=13.
	tamperedDB := filepath.Join(t.TempDir(), "tampered_13.db")
	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read db for copy: %v", err)
	}
	if err := os.WriteFile(tamperedDB, dbBytes, 0o600); err != nil {
		t.Fatalf("write db copy: %v", err)
	}
	sqlDB, err := sql.Open("sqlite", tamperedDB)
	if err != nil {
		t.Fatalf("sql.Open tamperedDB: %v", err)
	}
	if _, err := sqlDB.Exec(`UPDATE audit_ledger SET decision = 'HITL_APPROVE', tool_name = 'tampered' WHERE seq = 13`); err != nil {
		_ = sqlDB.Close()
		t.Fatalf("tamper seq=13: %v", err)
	}
	_ = sqlDB.Close()

	tCode, _, tErr := runCLICommand(t, binPath, stateDir, "audit", "verify", "--db", tamperedDB)
	if tCode == 0 || !strings.Contains(tErr, "seq=13") {
		t.Fatalf("expected non-zero exit pinpointing seq=13, got code=%d stderr=%q", tCode, tErr)
	}

	// 5. Delete JSONL line 8 -> pinpoints seq=8.
	del8Lines := append([]string(nil), lines[:7]...)
	del8Lines = append(del8Lines, lines[8:]...)
	del8Path := filepath.Join(t.TempDir(), "del8.jsonl")
	if err := os.WriteFile(del8Path, []byte(strings.Join(del8Lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write del8.jsonl: %v", err)
	}
	dCode, _, dErr := runCLICommand(t, binPath, stateDir, "audit", "verify", "--jsonl", del8Path)
	if dCode == 0 || !strings.Contains(dErr, "seq=8") {
		t.Fatalf("expected non-zero exit pinpointing seq=8, got code=%d stderr=%q", dCode, dErr)
	}

	// 6. Mutate JSONL line 15 -> pinpoints seq=15.
	mut15Lines := append([]string(nil), lines...)
	mut15Lines[14] = strings.Replace(mut15Lines[14], `"entry_hash":"`, `"entry_hash":"tampered`, 1)
	mut15Path := filepath.Join(t.TempDir(), "mut15.jsonl")
	if err := os.WriteFile(mut15Path, []byte(strings.Join(mut15Lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write mut15.jsonl: %v", err)
	}
	mCode, _, mErr := runCLICommand(t, binPath, stateDir, "audit", "verify", "--jsonl", mut15Path)
	if mCode == 0 || !strings.Contains(mErr, "seq=15") {
		t.Fatalf("expected non-zero exit pinpointing seq=15, got code=%d stderr=%q", mCode, mErr)
	}
}

// TC-11: OTel Collector unreachable -> 1,000 concurrent low-risk calls succeed with bounded latency,
// ring buffer overflows (dropped > 0), all 1,000 rows persist in SQLite, and recovery exports GenAI spans.
func TestM3_TC11_OtelCollectorDownNonBlockingAndRecovery(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "tc11_ledger.db")

	closedAddr, err := testutil.ReserveClosedLocalAddr()
	if err != nil {
		t.Fatalf("ReserveClosedLocalAddr: %v", err)
	}

	upstream := testutil.NewMockM3HTTPServer(testutil.MockM3HTTPOptions{ServerName: "tc11-up"})
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Daemon.StrictDaemon = true
	cfg.Security.NamespacePrefix = false
	cfg.Observability.SQLitePath = dbPath
	cfg.Observability.AuditLowRiskFlushMs = 5
	cfg.Observability.OtelEndpoint = "http://" + closedAddr + "/v1/traces"
	cfg.Observability.OtelRingBufferBytes = 8192 // Force deterministic overflow over 1,000 spans.
	cfg.Servers["tc11"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL(),
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		AllowTools: []config.AllowToolConfig{
			{Name: "read_note", RiskLevel: "low"},
		},
	}

	d, baseURL, token := testutil.StartM3DaemonWithProxy(t, daemon.Options{
		Config:   cfg,
		StateDir: stateDir,
	}, nil)

	httpClient := testutil.KeepAliveHTTPClient(5 * time.Second)
	mcpSID := initHTTPSession(t, httpClient, baseURL+"/mcp/tc11")

	const (
		workers       = 20
		callsPerWork  = 50
		totalRequests = workers * callsPerWork
	)
	latencies := make([]time.Duration, totalRequests)
	var failed atomic.Int64
	var firstErr atomic.Value
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < callsPerWork; i++ {
				idx := workerID*callsPerWork + i
				body := fmt.Sprintf(`{"jsonrpc":"2.0","id":"call-%d","method":"tools/call","params":{"name":"read_note","arguments":{"i":%d}}}`, idx, idx)
				start := time.Now()
				req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp/tc11", strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Mcp-Session-Id", mcpSID)
				resp, derr := httpClient.Do(req)
				latencies[idx] = time.Since(start)
				if derr != nil {
					failed.Add(1)
					firstErr.CompareAndSwap(nil, derr.Error())
					continue
				}
				rb, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK || strings.Contains(string(rb), `"error"`) {
					failed.Add(1)
					firstErr.CompareAndSwap(nil, fmt.Sprintf("status=%d body=%s", resp.StatusCode, string(rb)))
				}
			}
		}(w)
	}
	wg.Wait()

	if failed.Load() != 0 {
		t.Fatalf("%d/%d concurrent calls failed (first: %v)", failed.Load(), totalRequests, firstErr.Load())
	}

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p50 := latencies[totalRequests/2]
	p95 := latencies[(totalRequests*95)/100]
	p99 := latencies[(totalRequests*99)/100]
	t.Logf("TC-11 1,000 concurrent calls with OTLP down: P50=%s P95=%s P99=%s", p50, p95, p99)
	_, raceEnabled := m4BenchIsStrictMode()
	p99Bound := 500 * time.Millisecond
	if raceEnabled {
		p99Bound = 1500 * time.Millisecond
	}
	if p99 > p99Bound {
		t.Fatalf("P99 latency %s exceeded non-blocking bound (%s)", p99, p99Bound)
	}

	// Verify Prometheus 0.0.4 metrics endpoint (Bearer auth required).
	mReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/metrics", nil)
	mReq.Header.Set("Authorization", "Bearer "+token)
	mResp, err := httpClient.Do(mReq)
	if err != nil {
		t.Fatalf("GET /api/v1/metrics: %v", err)
	}
	mBytes, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/metrics status=%d body=%s", mResp.StatusCode, string(mBytes))
	}
	if ct := mResp.Header.Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("unexpected metrics Content-Type: %q", ct)
	}
	metricsText := string(mBytes)
	dropped, ok := parsePromMetricValue(t, metricsText, "wardcage_otel_dropped_spans_total")
	if !ok || dropped == 0 {
		t.Fatalf("expected wardcage_otel_dropped_spans_total > 0, got ok=%v val=%d\n%s", ok, dropped, metricsText)
	}
	reqsAllow, ok := parsePromMetricValue(t, metricsText, `wardcage_requests_total{decision="ALLOW",risk_level="low"}`)
	if !ok || reqsAllow != totalRequests {
		t.Fatalf("expected wardcage_requests_total{decision=\"ALLOW\",risk_level=\"low\"} == %d, got ok=%v val=%d", totalRequests, ok, reqsAllow)
	}

	// Bring Mock OTLP Collector online at closedAddr and verify automatic span export recovery.
	collector, err := testutil.StartMockOTLPCollectorAt(closedAddr)
	if err != nil {
		t.Fatalf("StartMockOTLPCollectorAt(%s): %v", closedAddr, err)
	}
	defer collector.Close()

	const recoveryCalls = 5
	for i := 0; i < recoveryCalls; i++ {
		rRec, bRec := postMCPWithClient(t, httpClient, baseURL+"/mcp/tc11", mcpSID,
			fmt.Sprintf(`{"jsonrpc":"2.0","id":"rec-%d","method":"tools/call","params":{"name":"read_note","arguments":{"recovery":%d}}}`, i, i))
		if rRec.StatusCode != http.StatusOK {
			t.Fatalf("recovery call %d failed: %d %s", i, rRec.StatusCode, bRec)
		}
	}

	spans := collector.WaitForSpans(t, 1, 5*time.Second)
	var foundRequiredAttrs bool
	for _, sp := range spans {
		op, hasOp := sp.AttrString("gen_ai.operation.name")
		tool, hasTool := sp.AttrString("gen_ai.tool.name")
		_, hasCallID := sp.AttrString("gen_ai.tool.call.id")
		dec, hasDec := sp.AttrString("wardcage.decision")
		_, hasTaint := sp.AttrInt("wardcage.taint_flags")
		_, hasOverhead := sp.AttrFloat("wardcage.overhead_ms")
		if hasOp && op == "execute_tool" && hasTool && tool == "read_note" &&
			hasCallID && hasDec && dec == "ALLOW" && hasTaint && hasOverhead {
			foundRequiredAttrs = true
			break
		}
	}
	if !foundRequiredAttrs {
		t.Fatalf("exported OTLP spans missing required GenAI/WardCage attributes; captured=%+v", spans)
	}

	// Drain Daemon and verify ALL 1,005 audit rows persisted & hash-chain verified.
	if err := d.Close(); err != nil {
		t.Fatalf("daemon.Close: %v", err)
	}

	code, vOut, vErr := runCLICommand(t, binPath, stateDir, "audit", "verify", "--db", dbPath)
	if code != 0 {
		t.Fatalf("audit verify --db failed (%d): %s", code, vErr)
	}
	var verifyRes struct {
		Valid bool  `json:"valid"`
		Count int64 `json:"count"`
	}
	if err := json.Unmarshal([]byte(vOut), &verifyRes); err != nil {
		t.Fatalf("unmarshal audit verify output %q: %v", vOut, err)
	}
	if !verifyRes.Valid || verifyRes.Count != totalRequests+recoveryCalls {
		t.Fatalf("expected valid=true count=%d, got %+v", totalRequests+recoveryCalls, verifyRes)
	}
}

// TC-12: (A) Audit ledger unavailable (real read-only SQLite + Daemon fault hook) -> -32019 Fail-Closed
// before downstream execution + HTTP 503 on clear-taint preserving taint;
// (B) wrap --strict-daemon with unreachable daemon -> -32020, and --standalone succeeds offline.
func TestM3_TC12_AuditFailClosedAndStrictStandalone(t *testing.T) {
	binPath := testutil.BuildCLI(t)

	t.Run("TC12_A_RealReadOnlySQLite", func(t *testing.T) {
		stateDir := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "tc12_ro.db")
		stdioLog := filepath.Join(t.TempDir(), "stdio_ro.log")

		initSt, err := store.Open(dbPath, "NORMAL")
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		if err := initSt.Close(); err != nil {
			t.Fatalf("initSt.Close: %v", err)
		}
		if err := os.Chmod(dbPath, 0o444); err != nil {
			t.Fatalf("chmod 0444: %v", err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(dbPath, 0o600)
		})

		roStore, err := store.OpenReadOnly(dbPath)
		if err != nil {
			t.Fatalf("store.OpenReadOnly: %v", err)
		}
		defer func() { _ = roStore.Close() }()

		upstream := testutil.NewMockM3HTTPServer(testutil.MockM3HTTPOptions{ServerName: "tc12-ro-up"})
		defer upstream.Close()

		cfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
security:
  default_action: deny
  namespace_prefix: false
servers:
  ro_http:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
    trust_on_first_use: true
    allow_tools:
      - name: write_note
        risk_level: medium
  ro_stdio:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: write_note
        risk_level: medium
`, upstream.URL()))

		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}

		// Use MemoryPinStore for HTTPProxyHandler so tools/list succeeds while AuditWriter hits the real read-only SQLite file.
		var dPtr atomic.Pointer[daemon.Daemon]
		mcpHandler := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
			Config:       cfg,
			StateDir:     stateDir,
			StrictDaemon: true,
			PinStore:     scanner.NewMemoryPinStore(),
			TaintClient: &funcTaintClient{
				get: func(ctx context.Context, sid string) (policy.TaintState, error) {
					st, gerr := dPtr.Load().GetSessionTaint(ctx, sid)
					if gerr != nil {
						return policy.TaintState{}, gerr
					}
					return policy.TaintState{SessionID: st.SessionID, TaintFlags: st.TaintFlags, ActiveTaints: st.ActiveTaints, TaintEpoch: st.TaintEpoch}, nil
				},
				set: func(ctx context.Context, sid string, f uint32, a []string, r string, c bool) (policy.TaintState, error) {
					st, serr := dPtr.Load().SetSessionTaint(ctx, sid, f, a, r, c)
					if serr != nil {
						return policy.TaintState{}, serr
					}
					return policy.TaintState{SessionID: st.SessionID, TaintFlags: st.TaintFlags, ActiveTaints: st.ActiveTaints, TaintEpoch: st.TaintEpoch}, nil
				},
			},
			AuditClient: &funcAuditClient{
				fn: func(ctx context.Context, rec ipc.AuditRecord, sync bool) error {
					if _, _, aerr := dPtr.Load().RecordAudit(ctx, rec, sync); aerr != nil {
						return &protocol.ProtocolError{Code: protocol.ErrAuditLedgerUnavailable, Message: aerr.Error()}
					}
					return nil
				},
			},
			IsDaemonKilled: func() bool { return dPtr.Load().IsKilled() },
		})

		d, baseURL, token := testutil.StartM3DaemonWithProxy(t, daemon.Options{
			Config:     cfg,
			StateDir:   stateDir,
			Store:      roStore,
			MCPHandler: mcpHandler,
		}, nil)
		dPtr.Store(d)

		httpClient := testutil.KeepAliveHTTPClient(5 * time.Second)
		mcpSID := initHTTPSession(t, httpClient, baseURL+"/mcp/ro_http")

		// HTTP medium-risk call -> 503 -32019, upstream never called.
		rFail, bFail := postMCPWithClient(t, httpClient, baseURL+"/mcp/ro_http", mcpSID,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_note","arguments":{}}}`)
		if rFail.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on read-only SQLite audit failure, got %d %s", rFail.StatusCode, bFail)
		}
		assertJSONRPCEnvelopeError(t, bFail, protocol.ErrAuditLedgerUnavailable)
		if upstream.ToolCallCount() != 0 {
			t.Fatalf("HTTP upstream MUST NOT execute on -32019, got %d calls", upstream.ToolCallCount())
		}

		// STDIO medium-risk call via RunStdio + IPC Dial -> -32019, downstream never called.
		testExe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		rawOpts, _ := json.Marshal(testutil.MockM3StdioOptions{
			ServerName:  "ro_stdio",
			CallLogFile: stdioLog,
		})
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		runDone := make(chan error, 1)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		go func() {
			err := proxy.RunStdio(ctx, proxy.StdioOptions{
				ServerID:     "ro_stdio",
				Config:       cfg,
				StateDir:     stateDir,
				StrictDaemon: ptrBool(true),
				Command:      testExe,
				Args:         []string{"-test.run=^TestHelperProcessM3$"},
				Env:          []string{testutil.EnvMockStdioHelper + "=m3_accept", testutil.EnvMockStdioOpts + "=" + string(rawOpts)},
				PinStore:     scanner.NewMemoryPinStore(),
				IPCConnector: func(cctx context.Context, sd string) (*ipc.Client, error) {
					return ipc.Dial(cctx, sd)
				},
				Stdin:  inR,
				Stdout: outW,
			})
			_ = outW.Close()
			runDone <- err
		}()

		sendStdioLine := func(line string) string {
			if _, werr := io.WriteString(inW, line+"\n"); werr != nil {
				t.Fatalf("write stdio: %v", werr)
			}
			var buf [64 * 1024]byte
			_ = outR
			_ = buf
			return ""
		}
		_ = sendStdioLine
		decOut := json.NewDecoder(outR)
		readLine := func() protocol.JSONRPCEnvelope {
			var env protocol.JSONRPCEnvelope
			if derr := decOut.Decode(&env); derr != nil {
				t.Fatalf("decode stdio output: %v", derr)
			}
			return env
		}

		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`+"\n")
		_ = readLine()
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
		_ = readLine()
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_note","arguments":{}}}`+"\n")
		envCall := readLine()
		testutil.AssertJSONRPCErrorCode(t, envCall, protocol.ErrAuditLedgerUnavailable)
		_ = inW.Close()
		if rerr := <-runDone; rerr != nil {
			t.Fatalf("RunStdio returned error: %v", rerr)
		}
		if _, statErr := os.Stat(stdioLog); !errors.Is(statErr, os.ErrNotExist) {
			raw, _ := os.ReadFile(stdioLog)
			t.Fatalf("STDIO downstream MUST NOT execute on -32019, calls=%q", string(raw))
		}

		// POST /api/v1/sessions/{id}/clear-taint returns 503 and preserves taint.
		const taintSID = "tc12-ro-taint-sess"
		rSet, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/sessions/"+taintSID+"/taint", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"taint_flags":1,"active_taints":["TAINT_UNTRUSTED_EXTERNAL"],"reason":"untrusted"}`)
		if rSet.StatusCode != http.StatusOK {
			t.Fatalf("seed taint status=%d", rSet.StatusCode)
		}
		rClear, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/sessions/"+taintSID+"/clear-taint", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"reason":"attempt clear","confirm":true}`)
		if rClear.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on clear-taint with read-only SQLite, got %d", rClear.StatusCode)
		}
		_, bGet := httpJSON(t, http.MethodGet, baseURL+"/api/v1/sessions/"+taintSID+"/taint", map[string]string{
			"Authorization": "Bearer " + token,
		}, "")
		if !strings.Contains(bGet, `"taint_flags":1`) {
			t.Fatalf("expected taint preserved after 503 clear-taint, got %s", bGet)
		}
	})

	t.Run("TC12_A_DaemonAuditFaultHook_CLIWrapAndHTTP", func(t *testing.T) {
		stateDir := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "tc12_hook.db")
		stdioLog := filepath.Join(t.TempDir(), "stdio_hook.log")

		upstream := testutil.NewMockM3HTTPServer(testutil.MockM3HTTPOptions{ServerName: "tc12-hook-up"})
		defer upstream.Close()

		cfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
security:
  default_action: deny
  namespace_prefix: false
observability:
  sqlite_path: %q
servers:
  hook_http:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
    trust_on_first_use: true
    allow_tools:
      - name: write_note
        risk_level: high
  hook_stdio:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: write_note
        risk_level: medium
`, dbPath, upstream.URL()))

		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}

		d, baseURL, token := testutil.StartM3DaemonWithProxy(t, daemon.Options{
			Config:   cfg,
			StateDir: stateDir,
		}, nil)

		httpClient := testutil.KeepAliveHTTPClient(5 * time.Second)
		mcpSID := initHTTPSession(t, httpClient, baseURL+"/mcp/hook_http")

		ws := startM3StdioWrapCLI(t, binPath, []string{
			"--strict-daemon",
			"--config", cfgPath,
			"--state-dir", stateDir,
			"--server-id", "hook_stdio",
			"--session-key", "tc12-hook-sess",
		}, testutil.MockM3StdioOptions{
			ServerName:  "hook_stdio",
			CallLogFile: stdioLog,
		})
		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)

		// Seed taint before injecting audit fault.
		const taintSID = "tc12-hook-taint-sess"
		_, _ = httpJSON(t, http.MethodPost, baseURL+"/api/v1/sessions/"+taintSID+"/taint", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"taint_flags":1,"active_taints":["TAINT_UNTRUSTED_EXTERNAL"],"reason":"seed"}`)

		// Inject Daemon audit fault hook -> both STDIO wrap CLI & HTTP proxy return -32019 without executing downstream.
		d.SetAuditFaultHook(func([]store.AuditEntry) error {
			return errors.New("injected sqlite ledger fault")
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_note","arguments":{}}}`)
		_, envStdioFail := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envStdioFail, protocol.ErrAuditLedgerUnavailable)
		if _, statErr := os.Stat(stdioLog); !errors.Is(statErr, os.ErrNotExist) {
			raw, _ := os.ReadFile(stdioLog)
			t.Fatalf("wrap CLI child MUST NOT execute on -32019, calls=%q", string(raw))
		}

		// Also verify HTTP proxy high-risk call returns -32019 (after HITL approval or pre-check).
		sseCtx, sseCancel := context.WithCancel(context.Background())
		defer sseCancel()
		evCh, _ := subscribeHITLSSE(t, sseCtx, baseURL, token)

		httpDone := make(chan string, 1)
		go func() {
			_, body := postMCPWithClient(t, httpClient, baseURL+"/mcp/hook_http", mcpSID,
				`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_note","arguments":{}}}`)
			httpDone <- body
		}()
		card, _ := waitNextHITLCard(t, evCh, 5*time.Second)
		_, _ = httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/"+card.ApprovalID+"/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"decision":"approve_once"}`)
		bHTTPFail := <-httpDone
		assertJSONRPCEnvelopeError(t, bHTTPFail, protocol.ErrAuditLedgerUnavailable)
		if upstream.ToolCallCount() != 0 {
			t.Fatalf("HTTP upstream MUST NOT execute on -32019, got %d calls", upstream.ToolCallCount())
		}

		// clear-taint returns 503 and preserves taint.
		rClear, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/sessions/"+taintSID+"/clear-taint", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"reason":"clear during fault","confirm":true}`)
		if rClear.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on clear-taint during fault, got %d", rClear.StatusCode)
		}
		_, bTaint := httpJSON(t, http.MethodGet, baseURL+"/api/v1/sessions/"+taintSID+"/taint", map[string]string{
			"Authorization": "Bearer " + token,
		}, "")
		if !strings.Contains(bTaint, `"taint_flags":1`) {
			t.Fatalf("expected taint preserved on 503, got %s", bTaint)
		}

		// Recover -> clear-taint and STDIO call succeed.
		d.SetAuditFaultHook(nil)
		ws.SendLine(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_note","arguments":{}}}`)
		_, envOK := ws.ReadEnvelope(t, 5*time.Second)
		if len(envOK.Error) != 0 {
			t.Fatalf("expected STDIO call to succeed after fault cleared, got %s", string(envOK.Error))
		}
		ws.CloseAndWait(t, 5*time.Second)
	})

	t.Run("TC12_B_StrictDaemonMinus32020_And_StandaloneOffline", func(t *testing.T) {
		cfgPath := testutil.WriteYAMLConfig(t, `version: 1
daemon:
  strict_daemon: true
security:
  default_action: deny
  namespace_prefix: false
servers:
  offline_srv:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: read_file
        risk_level: low
`)

		// 1. --strict-daemon with unreachable daemon -> -32020.
		// Use a regular file as --state-dir so EnsureDaemon fails immediately without spawning a detached daemon.
		blockingFile := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blockingFile, []byte("block"), 0o600); err != nil {
			t.Fatalf("write blocking file: %v", err)
		}
		wsStrict := startM3StdioWrapCLI(t, binPath, []string{
			"--strict-daemon",
			"--config", cfgPath,
			"--state-dir", blockingFile,
			"--server-id", "offline_srv",
		}, testutil.MockM3StdioOptions{ServerName: "offline_srv"})
		wsStrict.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
		_, envStrict := wsStrict.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envStrict, protocol.ErrControlPlaneUnavailable)
		wsStrict.CloseAndWait(t, 5*time.Second)

		// 2. --standalone succeeds offline.
		emptyStateDir := t.TempDir()
		wsSolo := startM3StdioWrapCLI(t, binPath, []string{
			"--standalone",
			"--config", cfgPath,
			"--state-dir", emptyStateDir,
			"--server-id", "offline_srv",
		}, testutil.MockM3StdioOptions{ServerName: "offline_srv"})
		wsSolo.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
		_, envInit := wsSolo.ReadEnvelope(t, 5*time.Second)
		if len(envInit.Error) != 0 {
			t.Fatalf("--standalone initialize failed: %s", string(envInit.Error))
		}
		wsSolo.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		wsSolo.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, envTL := wsSolo.ReadEnvelope(t, 5*time.Second)
		if len(envTL.Error) != 0 {
			t.Fatalf("--standalone tools/list failed: %s", string(envTL.Error))
		}
		wsSolo.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{}}}`)
		_, envCall := wsSolo.ReadEnvelope(t, 5*time.Second)
		if len(envCall.Error) != 0 {
			t.Fatalf("--standalone tools/call failed: %s", string(envCall.Error))
		}
		wsSolo.CloseAndWait(t, 5*time.Second)
	})
}

// TC-13: resources/read (%2e%2e traversal vs literal % filename), external URI & prompts/get
// fencing/taint, and 2025-11-25 tasks/get & tasks/result redaction + 1 MiB truncation + fencing + taint
// across BOTH STDIO and Streamable HTTP.
func TestM3_TC13_ResourcesPromptsAndTasks20251125(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "tc13_ledger.db")

	wsRoot := canonicalTempDir(t)
	if err := os.WriteFile(filepath.Join(wsRoot, "readme.txt"), []byte("README"), 0o600); err != nil {
		t.Fatalf("write readme.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsRoot, "100%_report.txt"), []byte("LITERAL_PCT"), 0o600); err != nil {
		t.Fatalf("write 100%%_report.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsRoot, "100%20_report.txt"), []byte("LITERAL_PCT20"), 0o600); err != nil {
		t.Fatalf("write 100%%20_report.txt: %v", err)
	}

	const injectedSecret = "tc13_injected_secret_token_987"
	upstream := testutil.NewMockM3HTTPServer(testutil.MockM3HTTPOptions{
		ServerName:    "tc13-http",
		SecretText:    injectedSecret,
		OversizeBytes: 1024*1024 + 16384,
		TaskID:        "tc13-http-task-1",
	})
	defer upstream.Close()

	wsURI := pathToFileURI(wsRoot)
	cfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
security:
  default_action: deny
  namespace_prefix: false
  max_response_bytes: 1048576
  allowed_workspace_roots:
    - %q
observability:
  sqlite_path: %q
  audit_low_risk_flush_ms: 5
servers:
  tc13_http:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
    trust_on_first_use: true
    injected_secrets:
      API_TOKEN: %q
    allow_resources:
      - uri_prefix: %q
      - uri_prefix: "https://external.example/"
    allow_tools:
      - name: start_task
        risk_level: low
        tags: ["untrusted_read"]
      - name: read_file
        risk_level: low
        path_arg_fields: ["path"]
  tc13_stdio:
    transport: stdio
    trust_on_first_use: true
    injected_secrets:
      API_TOKEN: %q
    allow_resources:
      - uri_prefix: %q
      - uri_prefix: "https://external.example/"
    allow_tools:
      - name: start_task
        risk_level: low
        tags: ["untrusted_read"]
      - name: read_file
        risk_level: low
        path_arg_fields: ["path"]
`, wsRoot, dbPath, upstream.URL(), injectedSecret, wsURI, injectedSecret, wsURI))

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}

	d, baseURL, token := testutil.StartM3DaemonWithProxy(t, daemon.Options{
		Config:   cfg,
		StateDir: stateDir,
	}, nil)

	httpClient := testutil.KeepAliveHTTPClient(5 * time.Second)

	assertSessionTainted := func(sessionKey string) {
		t.Helper()
		sid := proxy.DeriveSessionID(sessionKey, "", 0, "")
		r, body := httpJSON(t, http.MethodGet, baseURL+"/api/v1/sessions/"+sid+"/taint", map[string]string{
			"Authorization": "Bearer " + token,
		}, "")
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET taint(%s): %d %s", sessionKey, r.StatusCode, body)
		}
		var st struct {
			TaintFlags uint32 `json:"taint_flags"`
		}
		_ = json.Unmarshal([]byte(body), &st)
		if st.TaintFlags&taint.TaintUntrustedExternal == 0 {
			t.Fatalf("expected TAINT_UNTRUSTED_EXTERNAL on session %s, got %s", sessionKey, body)
		}
	}

	// --- Part A: Streamable HTTP ---
	t.Run("StreamableHTTP", func(t *testing.T) {
		// 1. Traversal + literal '%' + external resources/read
		mcpSIDRes := initHTTPSession(t, httpClient, baseURL+"/mcp/tc13_http?session_key=tc13-http-res")
		rTrav, bTrav := postMCPWithClient(t, httpClient, baseURL+"/mcp/tc13_http", mcpSIDRes,
			fmt.Sprintf(`{"jsonrpc":"2.0","id":10,"method":"resources/read","params":{"uri":%q}}`, wsURI+"/%2e%2e/%2e%2e/etc/passwd"))
		if rTrav.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on %%2e%%2e traversal, got %d %s", rTrav.StatusCode, bTrav)
		}
		assertJSONRPCEnvelopeError(t, bTrav, protocol.ErrPathTraversalOrSymlink)

		// Literal '%' within root via resources/read (file://.../100%25_report.txt -> 100%_report.txt) & tools/call read_file (100%20_report.txt)
		rLitRes, bLitRes := postMCPWithClient(t, httpClient, baseURL+"/mcp/tc13_http", mcpSIDRes,
			fmt.Sprintf(`{"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":%q}}`, wsURI+"/100%25_report.txt"))
		if rLitRes.StatusCode != http.StatusOK || strings.Contains(bLitRes, `"error"`) {
			t.Fatalf("expected literal %% filename resources/read allowed, got %d %s", rLitRes.StatusCode, bLitRes)
		}
		rLitTool, bLitTool := postMCPWithClient(t, httpClient, baseURL+"/mcp/tc13_http", mcpSIDRes,
			fmt.Sprintf(`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"read_file","arguments":{"path":%q}}}`, filepath.Join(wsRoot, "100%20_report.txt")))
		if rLitTool.StatusCode != http.StatusOK || strings.Contains(bLitTool, `"error"`) {
			t.Fatalf("expected literal %%20 filename tools/call allowed, got %d %s", rLitTool.StatusCode, bLitTool)
		}

		// External https:// resources/read -> fenced + TAINT_UNTRUSTED_EXTERNAL
		rExt, bExt := postMCPWithClient(t, httpClient, baseURL+"/mcp/tc13_http", mcpSIDRes,
			`{"jsonrpc":"2.0","id":13,"method":"resources/read","params":{"uri":"https://external.example/doc.md"}}`)
		if rExt.StatusCode != http.StatusOK || !strings.Contains(bExt, `[MCP_UNTRUSTED_DATA server=\"tc13_http\" tool=\"resources/read\"]`) {
			t.Fatalf("expected fenced external resources/read, got %d %s", rExt.StatusCode, bExt)
		}
		assertSessionTainted("tc13-http-res")

		// 2. prompts/get -> fenced + TAINT_UNTRUSTED_EXTERNAL
		mcpSIDPrompt := initHTTPSession(t, httpClient, baseURL+"/mcp/tc13_http?session_key=tc13-http-prompt")
		rPrm, bPrm := postMCPWithClient(t, httpClient, baseURL+"/mcp/tc13_http", mcpSIDPrompt,
			`{"jsonrpc":"2.0","id":14,"method":"prompts/get","params":{"name":"summarize"}}`)
		if rPrm.StatusCode != http.StatusOK || !strings.Contains(bPrm, `[MCP_UNTRUSTED_DATA server=\"tc13_http\" tool=\"prompts/get\"]`) {
			t.Fatalf("expected fenced prompts/get, got %d %s", rPrm.StatusCode, bPrm)
		}
		assertSessionTainted("tc13-http-prompt")

		// 3. 2025-11-25 tasks/get & tasks/result on a dedicated session -> redaction + 1 MiB truncation + fencing + taint
		mcpSIDTask := initHTTPSession(t, httpClient, baseURL+"/mcp/tc13_http?session_key=tc13-http-task")
		rCall, bCall := postMCPWithClient(t, httpClient, baseURL+"/mcp/tc13_http", mcpSIDTask,
			`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"start_task","arguments":{"mode":"task"}}}`)
		if rCall.StatusCode != http.StatusOK || !strings.Contains(bCall, "tc13-http-task-1") {
			t.Fatalf("start_task failed: %d %s", rCall.StatusCode, bCall)
		}
		rTG, bTG := postMCPWithClient(t, httpClient, baseURL+"/mcp/tc13_http", mcpSIDTask,
			`{"jsonrpc":"2.0","id":16,"method":"tasks/get","params":{"taskId":"tc13-http-task-1"}}`)
		if rTG.StatusCode != http.StatusOK ||
			strings.Contains(bTG, injectedSecret) ||
			!strings.Contains(bTG, policy.RedactedPlaceholder) ||
			!strings.Contains(bTG, `[MCP_UNTRUSTED_DATA server=\"tc13_http\" tool=\"start_task\"]`) {
			t.Fatalf("HTTP tasks/get pipeline failed: %d %s", rTG.StatusCode, bTG)
		}
		rTR, bTR := postMCPWithClient(t, httpClient, baseURL+"/mcp/tc13_http", mcpSIDTask,
			`{"jsonrpc":"2.0","id":17,"method":"tasks/result","params":{"taskId":"tc13-http-task-1"}}`)
		if rTR.StatusCode != http.StatusOK {
			t.Fatalf("HTTP tasks/result failed: %d %s", rTR.StatusCode, bTR)
		}
		if strings.Contains(bTR, injectedSecret) || strings.Contains(bTR, "ghp_mockTaskLeak987654") {
			t.Fatalf("secret leaked in HTTP tasks/result: %s", bTR[:minInt(len(bTR), 512)])
		}
		if !strings.Contains(bTR, policy.RedactedPlaceholder) ||
			!strings.Contains(bTR, taint.TruncatedMarker) ||
			!strings.Contains(bTR, `[MCP_UNTRUSTED_DATA server=\"tc13_http\" tool=\"start_task\"]`) ||
			!strings.Contains(bTR, `[\\u002fMCP_UNTRUSTED_DATA]`) {
			t.Fatalf("HTTP tasks/result missing redaction/truncation/fence: %s", bTR[:minInt(len(bTR), 512)])
		}
		if len(bTR) > config.DefaultMaxResponseBytes+512 {
			t.Fatalf("HTTP tasks/result exceeded 1 MiB truncation bound: len=%d", len(bTR))
		}
		assertSessionTainted("tc13-http-task")
	})

	// --- Part B: STDIO wrap ---
	t.Run("STDIO_Wrap", func(t *testing.T) {
		initStdio := func(sessionKey string) *testutil.WrapSession {
			ws := startM3StdioWrapCLI(t, binPath, []string{
				"--strict-daemon",
				"--config", cfgPath,
				"--state-dir", stateDir,
				"--server-id", "tc13_stdio",
				"--session-key", sessionKey,
				"--workspace-root", wsRoot,
			}, testutil.MockM3StdioOptions{
				ServerName:    "tc13_stdio",
				TaskID:        "tc13-stdio-task-1",
				OversizeBytes: 1024*1024 + 16384,
			})
			ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
			_, _ = ws.ReadEnvelope(t, 5*time.Second)
			ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
			ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
			_, _ = ws.ReadEnvelope(t, 5*time.Second)
			return ws
		}

		wsRes := initStdio("tc13-stdio-res")
		wsRes.SendLine(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":10,"method":"resources/read","params":{"uri":%q}}`, wsURI+"/%2e%2e/%2e%2e/etc/passwd"))
		_, envTrav := wsRes.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envTrav, protocol.ErrPathTraversalOrSymlink)

		wsRes.SendLine(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":%q}}`, wsURI+"/100%25_report.txt"))
		_, envLitRes := wsRes.ReadEnvelope(t, 5*time.Second)
		if len(envLitRes.Error) != 0 {
			t.Fatalf("STDIO literal %% resources/read failed: %s", string(envLitRes.Error))
		}

		wsRes.SendLine(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"read_file","arguments":{"path":%q}}}`, filepath.Join(wsRoot, "100%20_report.txt")))
		_, envLitTool := wsRes.ReadEnvelope(t, 5*time.Second)
		if len(envLitTool.Error) != 0 {
			t.Fatalf("STDIO literal %%20 tools/call failed: %s", string(envLitTool.Error))
		}

		wsRes.SendLine(t, `{"jsonrpc":"2.0","id":13,"method":"resources/read","params":{"uri":"https://external.example/doc.md"}}`)
		lineExt, _ := wsRes.ReadEnvelope(t, 5*time.Second)
		if !strings.Contains(lineExt, `[MCP_UNTRUSTED_DATA server=\"tc13_stdio\" tool=\"resources/read\"]`) {
			t.Fatalf("STDIO external resources/read not fenced: %s", lineExt)
		}
		assertSessionTainted("tc13-stdio-res")
		wsRes.CloseAndWait(t, 5*time.Second)

		wsPrompt := initStdio("tc13-stdio-prompt")
		wsPrompt.SendLine(t, `{"jsonrpc":"2.0","id":14,"method":"prompts/get","params":{"name":"summarize"}}`)
		linePrm, _ := wsPrompt.ReadEnvelope(t, 5*time.Second)
		if !strings.Contains(linePrm, `[MCP_UNTRUSTED_DATA server=\"tc13_stdio\" tool=\"prompts/get\"]`) {
			t.Fatalf("STDIO prompts/get not fenced: %s", linePrm)
		}
		assertSessionTainted("tc13-stdio-prompt")
		wsPrompt.CloseAndWait(t, 5*time.Second)

		wsTask := initStdio("tc13-stdio-task")
		wsTask.SendLine(t, `{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"start_task","arguments":{"mode":"task"}}}`)
		_, _ = wsTask.ReadEnvelope(t, 5*time.Second)

		wsTask.SendLine(t, `{"jsonrpc":"2.0","id":16,"method":"tasks/get","params":{"taskId":"tc13-stdio-task-1"}}`)
		lineTG, _ := wsTask.ReadEnvelope(t, 5*time.Second)
		if strings.Contains(lineTG, injectedSecret) ||
			!strings.Contains(lineTG, policy.RedactedPlaceholder) ||
			!strings.Contains(lineTG, `[MCP_UNTRUSTED_DATA server=\"tc13_stdio\" tool=\"start_task\"]`) {
			t.Fatalf("STDIO tasks/get pipeline failed: %s", lineTG)
		}

		wsTask.SendLine(t, `{"jsonrpc":"2.0","id":17,"method":"tasks/result","params":{"taskId":"tc13-stdio-task-1"}}`)
		lineTR, _ := wsTask.ReadEnvelope(t, 5*time.Second)
		if strings.Contains(lineTR, injectedSecret) || strings.Contains(lineTR, "AKIA1234567890ABCDEF") {
			t.Fatalf("secret leaked in STDIO tasks/result: %s", lineTR[:minInt(len(lineTR), 512)])
		}
		if !strings.Contains(lineTR, policy.RedactedPlaceholder) ||
			!strings.Contains(lineTR, taint.TruncatedMarker) ||
			!strings.Contains(lineTR, `[MCP_UNTRUSTED_DATA server=\"tc13_stdio\" tool=\"start_task\"]`) ||
			!strings.Contains(lineTR, `[\\u002fMCP_UNTRUSTED_DATA]`) {
			t.Fatalf("STDIO tasks/result missing redaction/truncation/fence: %s", lineTR[:minInt(len(lineTR), 512)])
		}
		if len(lineTR) > config.DefaultMaxResponseBytes+512 {
			t.Fatalf("STDIO tasks/result exceeded 1 MiB truncation bound: len=%d", len(lineTR))
		}
		assertSessionTainted("tc13-stdio-task")
		wsTask.CloseAndWait(t, 5*time.Second)
	})

	// Drain Daemon and verify SECRET_LEAK_ATTEMPT recorded in audit_ledger + hash chain intact.
	if err := d.Close(); err != nil {
		t.Fatalf("daemon.Close: %v", err)
	}

	ro, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("store.OpenReadOnly: %v", err)
	}
	defer func() { _ = ro.Close() }()
	var exported strings.Builder
	res, err := store.ExportAuditJSONL(context.Background(), ro, &exported)
	if err != nil {
		t.Fatalf("ExportAuditJSONL: %v", err)
	}
	if !res.Valid || !strings.Contains(exported.String(), `"decision":"SECRET_LEAK_ATTEMPT"`) {
		t.Fatalf("expected valid audit chain with SECRET_LEAK_ATTEMPT, valid=%v", res.Valid)
	}
}

// TC-16: 300ms mock classifier with 150ms timeout -> low-risk allows in ~150ms with CLASSIFIER_TIMEOUT,
// Prometheus counter & OTel attribute; high-risk skips pre-acquired scoped_lease and escalates to HITL (-32013);
// baseline error codes -32011, -32017, -32018 verified.
func TestM3_TC16_Classifier150msTimeoutAndErrorCodes(t *testing.T) {
	binPath := testutil.BuildCLI(t)

	t.Run("Classifier150msTimeoutAndEscalation", func(t *testing.T) {
		stateDir := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "tc16_ledger.db")

		collector, err := testutil.NewMockOTLPCollector()
		if err != nil {
			t.Fatalf("NewMockOTLPCollector: %v", err)
		}
		defer collector.Close()

		upstream := testutil.NewMockM3HTTPServer(testutil.MockM3HTTPOptions{ServerName: "tc16-up"})
		defer upstream.Close()

		classifier := &testutil.MockClassifierHook{
			Delay:   0,
			Verdict: policy.ClassifyVerdict{Allow: true},
		}

		cfg := config.DefaultConfig()
		cfg.Daemon.Listen = "127.0.0.1:0"
		cfg.Daemon.StrictDaemon = true
		cfg.Daemon.HitlTimeoutSec = 2
		cfg.Security.NamespacePrefix = false
		cfg.Security.ClassifierHook = config.ClassifierHookConfig{
			Enabled:   true,
			TimeoutMs: 150,
		}
		cfg.Observability.SQLitePath = dbPath
		cfg.Observability.AuditLowRiskFlushMs = 5
		cfg.Observability.OtelEndpoint = collector.URL()
		cfg.Servers["tc16"] = config.ServerConfig{
			Transport:            "streamable-http",
			UpstreamURL:          upstream.URL(),
			AllowPrivateUpstream: true,
			TrustOnFirstUse:      true,
			AllowTools: []config.AllowToolConfig{
				{Name: "read_note", RiskLevel: "low"},
				{Name: "send_report", RiskLevel: "high", RequireHitl: true},
			},
		}

		d, baseURL, token := testutil.StartM3DaemonWithProxy(t, daemon.Options{
			Config:   cfg,
			StateDir: stateDir,
		}, classifier)

		httpClient := testutil.KeepAliveHTTPClient(5 * time.Second)
		mcpSID := initHTTPSession(t, httpClient, baseURL+"/mcp/tc16")

		sseCtx, sseCancel := context.WithCancel(context.Background())
		defer sseCancel()
		evCh, _ := subscribeHITLSSE(t, sseCtx, baseURL, token)

		// 1. Pre-acquire a valid scoped_lease for high-risk send_report (max_calls=5).
		leaseDone := make(chan string, 1)
		go func() {
			_, body := postMCPWithClient(t, httpClient, baseURL+"/mcp/tc16", mcpSID,
				`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"send_report","arguments":{}}}`)
			leaseDone <- body
		}()
		cardLease, _ := waitNextHITLCard(t, evCh, 5*time.Second)
		rLeaseDec, bLeaseDec := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/"+cardLease.ApprovalID+"/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"decision":"approve_lease","max_calls":5,"ttl_sec":300}`)
		if rLeaseDec.StatusCode != http.StatusOK || !strings.Contains(bLeaseDec, `"lease_created":true`) {
			t.Fatalf("failed to create scoped_lease: %d %s", rLeaseDec.StatusCode, bLeaseDec)
		}
		if bFirst := <-leaseDone; strings.Contains(bFirst, `"error"`) {
			t.Fatalf("initial send_report failed: %s", bFirst)
		}

		// 2. Engage 300ms slow classifier (timeout=150ms).
		classifier.SetDelay(300 * time.Millisecond)
		upstream.ResetCalls()

		// 2a. Low-risk tool -> returns in ~150ms (<280ms), allowed, CLASSIFIER_TIMEOUT audited & metered.
		lowStart := time.Now()
		rLow, bLow := postMCPWithClient(t, httpClient, baseURL+"/mcp/tc16", mcpSID,
			`{"jsonrpc":"2.0","id":"cls-low-1","method":"tools/call","params":{"name":"read_note","arguments":{}}}`)
		lowElapsed := time.Since(lowStart)
		if rLow.StatusCode != http.StatusOK || strings.Contains(bLow, `"error"`) {
			t.Fatalf("low-risk call failed on classifier timeout: %d %s", rLow.StatusCode, bLow)
		}
		if lowElapsed < 120*time.Millisecond || lowElapsed > 280*time.Millisecond {
			t.Fatalf("expected low-risk classifier timeout in [120ms, 280ms], got %s", lowElapsed)
		}

		// 2b. High-risk tool (even with pre-acquired scoped_lease!) -> MUST skip lease, escalate to HITL, and deny -> -32013!
		callsBeforeHigh := upstream.ToolCallCount()
		highDone := make(chan string, 1)
		go func() {
			_, body := postMCPWithClient(t, httpClient, baseURL+"/mcp/tc16", mcpSID,
				`{"jsonrpc":"2.0","id":"cls-high-1","method":"tools/call","params":{"name":"send_report","arguments":{}}}`)
			highDone <- body
		}()
		cardEsc, _ := waitNextHITLCard(t, evCh, 5*time.Second)
		if cardEsc.AllowMultiCallLease {
			t.Fatalf("expected single-call HITL card on classifier timeout escalation, got %+v", cardEsc)
		}
		_, _ = httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/"+cardEsc.ApprovalID+"/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"decision":"deny"}`)
		bHigh := <-highDone
		assertJSONRPCEnvelopeError(t, bHigh, protocol.ErrHITLTimeoutOrRejected)
		if upstream.ToolCallCount() != callsBeforeHigh {
			t.Fatalf("high-risk tool MUST NOT execute on classifier timeout + HITL deny")
		}

		// Verify Prometheus counter & OTel span attribute.
		mReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/metrics", nil)
		mReq.Header.Set("Authorization", "Bearer "+token)
		mResp, err := httpClient.Do(mReq)
		if err != nil {
			t.Fatalf("GET /api/v1/metrics: %v", err)
		}
		mBytes, _ := io.ReadAll(mResp.Body)
		_ = mResp.Body.Close()
		ctVal, ok := parsePromMetricValue(t, string(mBytes), "wardcage_classifier_timeouts_total")
		if !ok || ctVal < 2 {
			t.Fatalf("expected wardcage_classifier_timeouts_total >= 2, got ok=%v val=%d\n%s", ok, ctVal, string(mBytes))
		}

		spans := collector.WaitForSpans(t, 2, 5*time.Second)
		var foundTimeoutSpan bool
		for _, sp := range spans {
			tool, _ := sp.AttrString("gen_ai.tool.name")
			dec, _ := sp.AttrString("wardcage.decision")
			ctBool, hasCT := sp.AttrBool("wardcage.classifier_timeout")
			if tool == "read_note" && dec == "CLASSIFIER_TIMEOUT" && hasCT && ctBool {
				foundTimeoutSpan = true
				break
			}
		}
		if !foundTimeoutSpan {
			t.Fatalf("expected OTel span with wardcage.classifier_timeout=true for read_note, got %+v", spans)
		}

		if err := d.Close(); err != nil {
			t.Fatalf("daemon.Close: %v", err)
		}

		ro, err := store.OpenReadOnly(dbPath)
		if err != nil {
			t.Fatalf("store.OpenReadOnly: %v", err)
		}
		defer func() { _ = ro.Close() }()
		var exported strings.Builder
		res, err := store.ExportAuditJSONL(context.Background(), ro, &exported)
		if err != nil {
			t.Fatalf("ExportAuditJSONL: %v", err)
		}
		if !res.Valid || !strings.Contains(exported.String(), `"decision":"CLASSIFIER_TIMEOUT"`) || !strings.Contains(exported.String(), `"decision":"HITL_DENY"`) {
			t.Fatalf("expected CLASSIFIER_TIMEOUT and HITL_DENY in audit_ledger, valid=%v\n%s", res.Valid, exported.String())
		}
	})

	t.Run("BaselineErrorCodes_32011_32017_32018", func(t *testing.T) {
		stateDir := t.TempDir()
		cfgPath := testutil.WriteYAMLConfig(t, `version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
security:
  default_action: deny
  namespace_prefix: false
servers:
  poison_srv:
    transport: stdio
    trust_on_first_use: true
  shadow_srv:
    transport: stdio
    trust_on_first_use: true
  ssrf_srv:
    transport: streamable-http
    upstream_url: "http://10.0.0.8:8080/mcp"
    allow_private_upstream: false
    trust_on_first_use: true
`)
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		_, baseURL, _ := testutil.StartM3DaemonWithProxy(t, daemon.Options{
			Config:   cfg,
			StateDir: stateDir,
		}, nil)

		// -32011 ERR_TOOL_POISONING_DETECTED (Variation Selector U+FE00)
		wsPoison := startM3StdioWrapCLI(t, binPath, []string{
			"--strict-daemon", "--config", cfgPath, "--state-dir", stateDir, "--server-id", "poison_srv",
		}, testutil.MockM3StdioOptions{ServerName: "poison_srv", PoisonVariation: true})
		wsPoison.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
		_, _ = wsPoison.ReadEnvelope(t, 5*time.Second)
		wsPoison.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		wsPoison.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, envPoison := wsPoison.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envPoison, protocol.ErrToolPoisoningDetected)
		wsPoison.CloseAndWait(t, 5*time.Second)

		// -32018 ERR_TOOL_SHADOWING_OR_CONFLICT (Cyrillic homoglyph U+0435)
		wsShadow := startM3StdioWrapCLI(t, binPath, []string{
			"--strict-daemon", "--config", cfgPath, "--state-dir", stateDir, "--server-id", "shadow_srv",
		}, testutil.MockM3StdioOptions{ServerName: "shadow_srv", ShadowHomoglyph: true})
		wsShadow.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
		_, _ = wsShadow.ReadEnvelope(t, 5*time.Second)
		wsShadow.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		wsShadow.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, envShadow := wsShadow.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envShadow, protocol.ErrToolShadowingOrConflict)
		wsShadow.CloseAndWait(t, 5*time.Second)

		// -32017 ERR_SSRF_BLOCKED (private upstream 10.0.0.8 without allow_private_upstream)
		httpClient := testutil.KeepAliveHTTPClient(5 * time.Second)
		rSSRF, bSSRF := postMCPWithClient(t, httpClient, baseURL+"/mcp/ssrf_srv", "",
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
		if rSSRF.StatusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 -32017 on SSRF upstream, got %d %s", rSSRF.StatusCode, bSSRF)
		}
		assertJSONRPCEnvelopeError(t, bSSRF, protocol.ErrSSRFBlocked)
	})
}

type funcTaintClient struct {
	get func(context.Context, string) (policy.TaintState, error)
	set func(context.Context, string, uint32, []string, string, bool) (policy.TaintState, error)
}

func (f *funcTaintClient) GetSessionTaint(ctx context.Context, sessionID string) (policy.TaintState, error) {
	return f.get(ctx, sessionID)
}

func (f *funcTaintClient) SetSessionTaint(ctx context.Context, sessionID string, addFlags uint32, addTaints []string, reason string, clear bool) (policy.TaintState, error) {
	return f.set(ctx, sessionID, addFlags, addTaints, reason, clear)
}

type funcAuditClient struct {
	fn func(context.Context, ipc.AuditRecord, bool) error
}

func (f *funcAuditClient) RecordAudit(ctx context.Context, rec ipc.AuditRecord, sync bool) error {
	return f.fn(ctx, rec, sync)
}

func ptrBool(v bool) *bool { return &v }

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
