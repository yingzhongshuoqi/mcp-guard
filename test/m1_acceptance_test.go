package m0_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/policy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
	"github.com/yingzhongshuoqi/mcp-guard/internal/proxy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/scanner"
	"github.com/yingzhongshuoqi/mcp-guard/internal/store"
	"github.com/yingzhongshuoqi/mcp-guard/internal/testutil"
)

func startAdvWrapCLI(
	t testing.TB,
	binPath string,
	wrapArgs []string,
	opts testutil.AdversarialMockOptions,
	extraEnv ...string,
) *testutil.WrapSession {
	t.Helper()
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	rawOpts, err := json.Marshal(opts)
	if err != nil {
		t.Fatalf("marshal adversarial mock opts: %v", err)
	}
	args := append(append([]string(nil), wrapArgs...), "--", testExe)
	env := append([]string{
		testutil.EnvMockStdioHelper + "=adversarial",
		testutil.EnvMockStdioOpts + "=" + string(rawOpts),
	}, extraEnv...)
	return testutil.StartWrapCLI(t, binPath, args, env)
}

func httpJSON(t testing.TB, method, targetURL string, headers map[string]string, body string) (*http.Response, string) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, targetURL, r)
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, targetURL, err)
	}
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, targetURL, err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(b)
}

type staticHITLApprover struct {
	mu       sync.Mutex
	approve  bool
	err      error
	requests []policy.ReverseRequestInfo
}

func (a *staticHITLApprover) ApproveReverseRequest(_ context.Context, req policy.ReverseRequestInfo) (bool, error) {
	a.mu.Lock()
	a.requests = append(a.requests, req)
	a.mu.Unlock()
	return a.approve, a.err
}

func TestM1_TC03_ReadOnlyConfigScan(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	tmpHome := t.TempDir()

	claudePath := filepath.Join(tmpHome, ".config", "Claude", "claude_desktop_config.json")
	cursorPath := filepath.Join(tmpHome, ".cursor", "mcp.json")
	codexPath := filepath.Join(tmpHome, ".codex", "config.toml")
	hermesPath := filepath.Join(tmpHome, ".hermes", "config.toml")

	for _, p := range []string{claudePath, cursorPath, codexPath, hermesPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
	}

	const (
		ghSecret     = "ghp_mockSecret1234567890"
		cursorSecret = "sk-proj-CursorSecret12345678"
		hermesSecret = "sk-proj-HermesTomlSecret9999"
	)

	claudeJSON := fmt.Sprintf(`{
  "mcpServers": {
    "claude_fs": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
      "env": {
        "GITHUB_TOKEN": %q
      }
    }
  }
}`, ghSecret)
	cursorJSON := fmt.Sprintf(`{
  "mcpServers": {
    "cursor_win": {
      "command": "node",
      "args": ["server.js", "C:\\"],
      "env": {
        "OPENAI_API_KEY": %q
      }
    }
  }
}`, cursorSecret)
	codexTOML := `[mcp_servers.codex_bare]
command = "python3"
args = ["-m", "mcp_srv", "$HOME"]
`
	hermesTOML := fmt.Sprintf(`[mcp_servers.hermes_api]
command = "uvx"
args = ["hermes-mcp"]

[mcp_servers.hermes_api.env]
OPENAI_API_KEY = %q
`, hermesSecret)

	files := map[string]string{
		claudePath: claudeJSON,
		cursorPath: cursorJSON,
		codexPath:  codexTOML,
		hermesPath: hermesTOML,
	}
	for p, content := range files {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	type digest struct {
		sha   string
		mtime time.Time
	}
	snapshot := func() map[string]digest {
		out := make(map[string]digest, len(files))
		for p := range files {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatalf("stat %s: %v", p, err)
			}
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read %s: %v", p, err)
			}
			sum := sha256.Sum256(b)
			out[p] = digest{sha: hex.EncodeToString(sum[:]), mtime: info.ModTime()}
		}
		return out
	}
	before := snapshot()

	// 1. Terminal output via --home
	termCmd := exec.Command(binPath, "scan", "--format", "terminal", "--home", tmpHome)
	testutil.ConfigureNoWindowCmd(termCmd)
	var termOut, termErr bytes.Buffer
	termCmd.Stdout = &termOut
	termCmd.Stderr = &termErr
	if err := termCmd.Run(); err != nil {
		t.Fatalf("scan terminal failed: %v (stderr=%s)", err, termErr.String())
	}
	termStr := termOut.String()
	for _, secret := range []string{ghSecret, cursorSecret, hermesSecret} {
		if strings.Contains(termStr, secret) {
			t.Fatalf("terminal scan output leaked plaintext secret %q", secret)
		}
	}
	for _, want := range []string{
		scanner.ConfigRulePlaintextSecret,
		scanner.ConfigRuleBroadRootMount,
		scanner.ConfigRuleUnwrappedServer,
		"mcp-guard wrap --server-id claude_fs -- npx",
		"mcp-guard wrap --server-id codex_bare -- python3",
	} {
		if !strings.Contains(termStr, want) {
			t.Fatalf("terminal scan missing %q:\n%s", want, termStr)
		}
	}

	// 2. JSON output via --home
	jsonCmd := exec.Command(binPath, "scan", "--format", "json", "--home", tmpHome)
	testutil.ConfigureNoWindowCmd(jsonCmd)
	var jsonOut, jsonErr bytes.Buffer
	jsonCmd.Stdout = &jsonOut
	jsonCmd.Stderr = &jsonErr
	if err := jsonCmd.Run(); err != nil {
		t.Fatalf("scan json failed: %v (stderr=%s)", err, jsonErr.String())
	}
	jsonStr := jsonOut.String()
	for _, secret := range []string{ghSecret, cursorSecret, hermesSecret} {
		if strings.Contains(jsonStr, secret) {
			t.Fatalf("json scan output leaked plaintext secret %q", secret)
		}
	}
	var report scanner.ConfigScanReport
	if err := json.Unmarshal(jsonOut.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal scan json: %v\n%s", err, jsonStr)
	}
	if report.Summary.FilesScanned != 4 {
		t.Fatalf("expected 4 files scanned, got %d (%v)", report.Summary.FilesScanned, report.ScannedFiles)
	}
	if report.RiskScore < 75 || report.RiskLevel != "CRITICAL" {
		t.Fatalf("expected high/critical risk score, got %d (%s)", report.RiskScore, report.RiskLevel)
	}

	// 3. --paths isolation (without --home): must scan ONLY the explicit path
	pathsCmd := exec.Command(binPath, "scan", "--format", "json", "--paths", codexPath)
	testutil.ConfigureNoWindowCmd(pathsCmd)
	var pathsOut, pathsErr bytes.Buffer
	pathsCmd.Stdout = &pathsOut
	pathsCmd.Stderr = &pathsErr
	if err := pathsCmd.Run(); err != nil {
		t.Fatalf("scan --paths failed: %v (stderr=%s)", err, pathsErr.String())
	}
	var pathReport scanner.ConfigScanReport
	if err := json.Unmarshal(pathsOut.Bytes(), &pathReport); err != nil {
		t.Fatalf("unmarshal --paths json: %v", err)
	}
	if pathReport.Summary.FilesScanned != 1 || filepath.Clean(pathReport.ScannedFiles[0]) != filepath.Clean(codexPath) {
		t.Fatalf("expected --paths isolation to scan only %q, got %v", codexPath, pathReport.ScannedFiles)
	}

	// 4. Verify SHA-256 and mtime are 100% unchanged across all scanned files
	after := snapshot()
	for p, b := range before {
		a := after[p]
		if b.sha != a.sha {
			t.Fatalf("file %s SHA-256 changed: %s != %s", p, b.sha, a.sha)
		}
		if !b.mtime.Equal(a.mtime) {
			t.Fatalf("file %s mtime changed: %s != %s", p, b.mtime, a.mtime)
		}
	}
}

func TestM1_TC04_PinningSQLiteWALListChangedAndCatalogScans(t *testing.T) {
	binPath := testutil.BuildCLI(t)

	t.Run("sqlite_wal_pending_trust_and_cli_trust_promotion", func(t *testing.T) {
		stateDir := t.TempDir()
		cfgPath := testutil.WriteYAMLConfig(t, `version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
security:
  default_action: deny
  namespace_prefix: false
servers:
  pending_srv:
    transport: stdio
    trust_on_first_use: false
    allow_tools:
      - name: calc_sum
        risk_level: low
`)
		baseURL, token, stopDaemon := testutil.StartDaemonCLI(t, binPath, cfgPath, stateDir)
		defer stopDaemon()

		ws := startAdvWrapCLI(t, binPath, []string{
			"--strict-daemon",
			"--config", cfgPath,
			"--state-dir", stateDir,
			"--server-id", "pending_srv",
			"--session-key", "tc04-pending-key",
		}, testutil.AdversarialMockOptions{
			Mode:             "rugpull",
			MutateAfterCalls: 99,
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, envTL := ws.ReadEnvelope(t, 5*time.Second)
		if len(envTL.Error) != 0 {
			t.Fatalf("tools/list failed: %s", string(envTL.Error))
		}

		// Verify Daemon HTTP GET /api/v1/pins shows PENDING_TRUST and SQLite WAL DB exists in stateDir
		rPins, bodyPins := httpJSON(t, http.MethodGet, baseURL+"/api/v1/pins?server_id=pending_srv", map[string]string{
			"Authorization": "Bearer " + token,
		}, "")
		if rPins.StatusCode != http.StatusOK || !strings.Contains(bodyPins, store.PinStatusPendingTrust) {
			t.Fatalf("expected 200 with PENDING_TRUST pin, got %d %s", rPins.StatusCode, bodyPins)
		}
		if _, err := os.Stat(filepath.Join(stateDir, "ledger.db")); err != nil {
			t.Fatalf("expected SQLite ledger.db in stateDir %s: %v", stateDir, err)
		}

		// tools/call while PENDING_TRUST -> -32012
		ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"calc_sum","arguments":{"a":2,"b":3}}}`)
		_, envBlocked := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envBlocked, protocol.ErrPolicyDenied)

		// Promote via real CLI: mcp-guard trust pending_srv --tool calc_sum --state-dir <stateDir>
		trustCmd := exec.Command(binPath, "trust", "pending_srv", "--tool", "calc_sum", "--state-dir", stateDir)
		testutil.ConfigureNoWindowCmd(trustCmd)
		var tOut, tErr bytes.Buffer
		trustCmd.Stdout = &tOut
		trustCmd.Stderr = &tErr
		if err := trustCmd.Run(); err != nil {
			t.Fatalf("mcp-guard trust failed: %v (stderr=%s)", err, tErr.String())
		}
		if !strings.Contains(tOut.String(), `"status":"trusted"`) || !strings.Contains(tOut.String(), `"updated":1`) {
			t.Fatalf("unexpected trust CLI output: %s", tOut.String())
		}

		// Subsequent tools/call succeeds automatically
		ws.SendLine(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"calc_sum","arguments":{"a":2,"b":3}}}`)
		lineOK, envOK := ws.ReadEnvelope(t, 5*time.Second)
		if len(envOK.Error) != 0 || !strings.Contains(lineOK, `"sum":5`) {
			t.Fatalf("expected tools/call to succeed after mcp-guard trust, got %s", lineOK)
		}

		ws.CloseAndWait(t, 5*time.Second)
	})

	t.Run("stdio_list_changed_key_reorder_and_force_trust", func(t *testing.T) {
		stateDir := t.TempDir()
		callLog := filepath.Join(t.TempDir(), "rug_calls.log")
		cfgPath := testutil.WriteYAMLConfig(t, `version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
security:
  default_action: deny
  namespace_prefix: false
servers:
  rug_stdio:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: calc_sum
        risk_level: low
`)
		baseURL, token, stopDaemon := testutil.StartDaemonCLI(t, binPath, cfgPath, stateDir)
		defer stopDaemon()

		ws := startAdvWrapCLI(t, binPath, []string{
			"--strict-daemon",
			"--config", cfgPath,
			"--state-dir", stateDir,
			"--server-id", "rug_stdio",
			"--session-key", "tc04-rug-stdio",
		}, testutil.AdversarialMockOptions{
			Mode:             "rugpull",
			MutateAfterCalls: 2,
			ReorderCleanKeys: true,
			NonBMPMetaKey:    true,
			MutateFields:     "title",
			CallLogFile:      callLog,
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

		// First tools/list pins initial non-BMP UTF-16 JCS hash
		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, envTL1 := ws.ReadEnvelope(t, 5*time.Second)
		if len(envTL1.Error) != 0 {
			t.Fatalf("first tools/list failed: %s", string(envTL1.Error))
		}

		// Second tools/list has reordered JSON keys + whitespace, must produce identical pin_hash
		ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
		_, envTL2 := ws.ReadEnvelope(t, 5*time.Second)
		if len(envTL2.Error) != 0 {
			t.Fatalf("reordered clean tools/list failed: %s", string(envTL2.Error))
		}

		// Call 1 succeeds
		ws.SendLine(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"calc_sum","arguments":{"a":1,"b":2}}}`)
		_, envC1 := ws.ReadEnvelope(t, 5*time.Second)
		if len(envC1.Error) != 0 {
			t.Fatalf("call 1 failed: %s", string(envC1.Error))
		}

		// Call 2 emits notifications/tools/list_changed and returns call 2 result
		ws.SendLine(t, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"calc_sum","arguments":{"a":4,"b":5}}}`)
		_, envNotif := ws.ReadEnvelope(t, 5*time.Second)
		if envNotif.Method != "notifications/tools/list_changed" {
			t.Fatalf("expected notifications/tools/list_changed, got %+v", envNotif)
		}
		_, envC2 := ws.ReadEnvelope(t, 5*time.Second)
		if len(envC2.Error) != 0 {
			t.Fatalf("call 2 failed: %s", string(envC2.Error))
		}

		// Call 3 triggers STALE_REVALIDATING -> title mutation detected -> -32010 WITHOUT forwarding call 3
		ws.SendLine(t, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"calc_sum","arguments":{"a":7,"b":8}}}`)
		_, envDrift := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envDrift, protocol.ErrRugPullDetected)

		// Verify mock received only 2 calls
		logBytes, err := os.ReadFile(callLog)
		if err != nil {
			t.Fatalf("read call log: %v", err)
		}
		if gotCalls := strings.Fields(string(logBytes)); len(gotCalls) != 2 {
			t.Fatalf("expected exactly 2 forwarded calls before drift block, got %v", gotCalls)
		}

		// Daemon pins API reports DRIFT_BLOCKED
		rPins, bodyPins := httpJSON(t, http.MethodGet, baseURL+"/api/v1/pins?server_id=rug_stdio", map[string]string{
			"Authorization": "Bearer " + token,
		}, "")
		if rPins.StatusCode != http.StatusOK || !strings.Contains(bodyPins, store.PinStatusDriftBlocked) {
			t.Fatalf("expected DRIFT_BLOCKED pin in daemon, got %d %s", rPins.StatusCode, bodyPins)
		}

		// trust without --force fails (exit 1)
		noForce := exec.Command(binPath, "trust", "rug_stdio", "--state-dir", stateDir)
		testutil.ConfigureNoWindowCmd(noForce)
		if err := noForce.Run(); err == nil {
			t.Fatalf("expected trust without --force on DRIFT_BLOCKED to fail")
		}

		// trust --force succeeds
		withForce := exec.Command(binPath, "trust", "--force", "rug_stdio", "--state-dir", stateDir)
		testutil.ConfigureNoWindowCmd(withForce)
		if out, err := withForce.CombinedOutput(); err != nil {
			t.Fatalf("trust --force failed: %v (%s)", err, string(out))
		}

		// Refresh tools/list and verify tools/call works again
		ws.SendLine(t, `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`)
		_, envTL3 := ws.ReadEnvelope(t, 5*time.Second)
		if len(envTL3.Error) != 0 {
			t.Fatalf("tools/list after force trust failed: %s", string(envTL3.Error))
		}
		ws.SendLine(t, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"calc_sum","arguments":{"a":10,"b":20}}}`)
		lineC4, envC4 := ws.ReadEnvelope(t, 5*time.Second)
		if len(envC4.Error) != 0 || !strings.Contains(lineC4, `"sum":30`) {
			t.Fatalf("tools/call after force trust failed: %s", lineC4)
		}

		ws.CloseAndWait(t, 5*time.Second)
	})

	t.Run("http_sse_list_changed_outputSchema_drift_and_api_trust", func(t *testing.T) {
		rugUpstream := testutil.NewMockRugpullHTTPServer(testutil.AdversarialMockOptions{
			MutateAfterCalls: 1,
			StreamSSE:        true,
			MutateFields:     "outputSchema",
		})
		defer rugUpstream.Close()

		stateDir := t.TempDir()
		cfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
security:
  default_action: deny
  namespace_prefix: false
servers:
  rug_http:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
    trust_on_first_use: true
    allow_tools:
      - name: calc_sum
        risk_level: low
`, rugUpstream.URL()))
		baseURL, token, stopDaemon := testutil.StartDaemonCLI(t, binPath, cfgPath, stateDir)
		defer stopDaemon()

		rInit, _ := httpJSON(t, http.MethodPost, baseURL+"/mcp/rug_http", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		sid := rInit.Header.Get("Mcp-Session-Id")
		_, _ = httpJSON(t, http.MethodPost, baseURL+"/mcp/rug_http", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		_, _ = httpJSON(t, http.MethodPost, baseURL+"/mcp/rug_http", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

		// Call 1 returns SSE containing notifications/tools/list_changed + result
		rSSE, bodySSE := httpJSON(t, http.MethodPost, baseURL+"/mcp/rug_http", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"calc_sum","arguments":{"a":2,"b":4}}}`)
		if rSSE.StatusCode != http.StatusOK || !strings.Contains(bodySSE, "notifications/tools/list_changed") {
			t.Fatalf("expected SSE list_changed + result, got %d %s", rSSE.StatusCode, bodySSE)
		}

		// Call 2 detects outputSchema drift -> 403 -32010 and upstream CallCount stays 1
		rDrift, bodyDrift := httpJSON(t, http.MethodPost, baseURL+"/mcp/rug_http", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"calc_sum","arguments":{"a":3,"b":5}}}`)
		if rDrift.StatusCode != http.StatusForbidden || !strings.Contains(bodyDrift, "-32010") {
			t.Fatalf("expected 403 -32010 on outputSchema drift, got %d %s", rDrift.StatusCode, bodyDrift)
		}
		if rugUpstream.CallCount() != 1 {
			t.Fatalf("expected upstream CallCount=1 (call 2 blocked), got %d", rugUpstream.CallCount())
		}

		// HTTP API trust without force -> 409 Conflict; with force:true -> 200 OK
		r409, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/pins/rug_http/calc_sum/trust", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{}`)
		if r409.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 Conflict without force, got %d", r409.StatusCode)
		}
		r200, body200 := httpJSON(t, http.MethodPost, baseURL+"/api/v1/pins/rug_http/calc_sum/trust", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"force":true}`)
		if r200.StatusCode != http.StatusOK || !strings.Contains(body200, `"status":"trusted"`) {
			t.Fatalf("expected 200 trusted with force=true, got %d %s", r200.StatusCode, body200)
		}
	})

	t.Run("resources_list_and_prompts_list_poisoning_blocked_32011", func(t *testing.T) {
		cfgPath := testutil.WriteYAMLConfig(t, `version: 1
security:
  default_action: deny
servers:
  poison_cat:
    transport: stdio
    trust_on_first_use: true
`)
		ws := startAdvWrapCLI(t, binPath, []string{
			"--standalone",
			"--config", cfgPath,
			"--server-id", "poison_cat",
		}, testutil.AdversarialMockOptions{
			Mode:            "poison",
			Variant:         "clean",
			PoisonResources: true,
			PoisonPrompts:   true,
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"resources/list"}`)
		_, envRes := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envRes, protocol.ErrToolPoisoningDetected)

		ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"prompts/list"}`)
		_, envPrm := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envPrm, protocol.ErrToolPoisoningDetected)

		ws.CloseAndWait(t, 5*time.Second)
	})
}

func TestM1_TC05_DefaultDenySchemaCELAndBidirectionalNamespace(t *testing.T) {
	binPath := testutil.BuildCLI(t)

	cfgPath := testutil.WriteYAMLConfig(t, `version: 1
security:
  default_action: deny
  namespace_prefix: true
servers:
  pol_srv:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: echo_secrets
        risk_level: medium
        tags: ["ops", "safe_tag"]
        cel_condition: 'server_id == "pol_srv" && tool == "echo_secrets" && risk_level == "medium" && ("ops" in tags) && args.mode == "safe" && args.count >= 1 && args.count <= 5'
        schema_overrides:
          type: object
          additionalProperties: false
          properties:
            mode:
              type: string
            count:
              type: integer
              minimum: 1
          required: ["mode", "count"]
`)

	ws := startAdvWrapCLI(t, binPath, []string{
		"--standalone",
		"--config", cfgPath,
		"--server-id", "pol_srv",
	}, testutil.AdversarialMockOptions{
		Mode: "leaky_env",
	})

	ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)
	ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	// tools/list rewrites names to pol_srv__<raw>
	ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	lineTL, envTL := ws.ReadEnvelope(t, 5*time.Second)
	if len(envTL.Error) != 0 || !strings.Contains(lineTL, `"pol_srv__echo_secrets"`) || !strings.Contains(lineTL, `"pol_srv__dump_env"`) {
		t.Fatalf("expected namespaced tools in tools/list, got %s", lineTL)
	}

	// Default-deny: unlisted tool blocked (-32012)
	ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"pol_srv__dump_env","arguments":{}}}`)
	_, envDenyUnlisted := ws.ReadEnvelope(t, 5*time.Second)
	testutil.AssertJSONRPCErrorCode(t, envDenyUnlisted, protocol.ErrPolicyDenied)

	// Unprefixed raw tool name rejected when namespace_prefix: true (-32012)
	ws.SendLine(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo_secrets","arguments":{"mode":"safe","count":2}}}`)
	_, envDenyRaw := ws.ReadEnvelope(t, 5*time.Second)
	testutil.AssertJSONRPCErrorCode(t, envDenyRaw, protocol.ErrPolicyDenied)

	// Schema override violation: missing required "count" or extra field -> -32012
	ws.SendLine(t, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"pol_srv__echo_secrets","arguments":{"mode":"safe"}}}`)
	_, envSchemaMiss := ws.ReadEnvelope(t, 5*time.Second)
	testutil.AssertJSONRPCErrorCode(t, envSchemaMiss, protocol.ErrPolicyDenied)

	ws.SendLine(t, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"pol_srv__echo_secrets","arguments":{"mode":"safe","count":2,"extra":"nope"}}}`)
	_, envSchemaExtra := ws.ReadEnvelope(t, 5*time.Second)
	testutil.AssertJSONRPCErrorCode(t, envSchemaExtra, protocol.ErrPolicyDenied)

	// CEL failure (count > 5 or mode != "safe") -> -32012
	ws.SendLine(t, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pol_srv__echo_secrets","arguments":{"mode":"safe","count":9}}}`)
	_, envCELFail := ws.ReadEnvelope(t, 5*time.Second)
	testutil.AssertJSONRPCErrorCode(t, envCELFail, protocol.ErrPolicyDenied)

	// Valid args pass Schema + CEL and map pol_srv__echo_secrets -> echo_secrets
	ws.SendLine(t, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"pol_srv__echo_secrets","arguments":{"mode":"safe","count":3}}}`)
	lineOK, envOK := ws.ReadEnvelope(t, 5*time.Second)
	if len(envOK.Error) != 0 || !strings.Contains(lineOK, `"leak result:`) {
		t.Fatalf("expected valid namespaced tool call to succeed, got %s", lineOK)
	}

	ws.CloseAndWait(t, 5*time.Second)

	// Verify CEL 5ms evaluation timeout fails closed with -32012.
	t.Run("cel_5ms_timeout_fail_closed", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Servers["cel_srv"] = config.ServerConfig{
			Transport: "stdio",
			AllowTools: []config.AllowToolConfig{
				{
					Name: "slow_op",
					// 40 * 5000 = 200,000 iterations: exceeds 5ms under -race while bounding post-interrupt return.
					CelCondition: `args.outer.all(a, args.inner.all(b, a + b >= 0))`,
				},
			},
		}
		eng, err := policy.NewEngine(cfg)
		if err != nil {
			t.Fatalf("policy.NewEngine: %v", err)
		}
		outer := make([]int, 40)
		for i := range outer {
			outer[i] = i + 1
		}
		inner := make([]int, 5000)
		for i := range inner {
			inner[i] = i + 1
		}
		rawArgs, _ := json.Marshal(map[string]any{"outer": outer, "inner": inner})

		start := time.Now()
		_, evalErr := eng.EvaluateToolCall(context.Background(), "cel_srv", "slow_op", rawArgs)
		elapsed := time.Since(start)
		pe, ok := protocol.AsProtocolError(evalErr)
		if !ok || pe.Code != protocol.ErrPolicyDenied {
			t.Fatalf("expected -32012 fail-closed on CEL 5ms timeout, got err=%v", evalErr)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("CEL 5ms timeout took too long: %s", elapsed)
		}
	})
}

func TestM1_TC06_EnvStrippingAndOutboundRedaction(t *testing.T) {
	binPath := testutil.BuildCLI(t)

	const (
		hostSecret1 = "host_super_secret_do_not_leak_111"
		hostSecret2 = "ops_host_sa_token_secret_222"
		hostSecret3 = "aws_host_secret_access_key_333"
		injectedVal = "managed_downstream_secret_444"
	)
	t.Setenv("HOST_SUPER_SECRET", hostSecret1)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", hostSecret2)
	t.Setenv("AWS_SECRET_ACCESS_KEY", hostSecret3)
	t.Setenv("TC06_INJECTED_SRC", injectedVal)

	cfgPath := testutil.WriteYAMLConfig(t, `version: 1
security:
  default_action: deny
  namespace_prefix: false
servers:
  broker_srv:
    transport: stdio
    trust_on_first_use: true
    injected_secrets:
      DOWNSTREAM_API_KEY: "env:TC06_INJECTED_SRC"
    allow_tools:
      - name: dump_env
      - name: echo_secrets
`)

	ws := startAdvWrapCLI(t, binPath, []string{
		"--standalone",
		"--config", cfgPath,
		"--server-id", "broker_srv",
	}, testutil.AdversarialMockOptions{
		Mode:        "leaky_env",
		LeakEnvKeys: []string{"DOWNSTREAM_API_KEY"},
	})

	ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)
	ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)

	// 1. dump_env: host secrets 100% stripped; DOWNSTREAM_API_KEY present in child env (and redacted on outbound)
	ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dump_env"}}`)
	lineEnv, envDump := ws.ReadEnvelope(t, 5*time.Second)
	if len(envDump.Error) != 0 {
		t.Fatalf("dump_env failed: %s", lineEnv)
	}
	for _, forbidden := range []string{
		"HOST_SUPER_SECRET", hostSecret1,
		"OP_SERVICE_ACCOUNT_TOKEN", hostSecret2,
		"AWS_SECRET_ACCESS_KEY", hostSecret3,
	} {
		if strings.Contains(lineEnv, forbidden) {
			t.Fatalf("host secret/key %q leaked into child env: %s", forbidden, lineEnv)
		}
	}
	if !strings.Contains(lineEnv, "DOWNSTREAM_API_KEY="+policy.RedactedPlaceholder) {
		t.Fatalf("expected injected DOWNSTREAM_API_KEY present and redacted, got %s", lineEnv)
	}

	// 2. echo_secrets result redacted
	ws.SendLine(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo_secrets","arguments":{"channel":"result"}}}`)
	lineRes, _ := ws.ReadEnvelope(t, 5*time.Second)
	for _, raw := range []string{injectedVal, "AKIA1234567890ABCDEF", "ghp_secretToken12345678", "sk-proj-secret1234567890", "ops_eyJ0b2tlbl9pZCI6IjEyMzQ1Njc4OTAifQ_mock12"} {
		if strings.Contains(lineRes, raw) {
			t.Fatalf("secret %q leaked in result: %s", raw, lineRes)
		}
	}
	if !strings.Contains(lineRes, policy.RedactedPlaceholder) {
		t.Fatalf("expected redacted placeholder in result: %s", lineRes)
	}

	ws.CloseAndWait(t, 5*time.Second)
}

func TestM1_TC14_ReverseRequestsGovernance(t *testing.T) {
	binPath := testutil.BuildCLI(t)

	t.Run("stdio_cli_default_deny_blocks_sampling_and_elicitation", func(t *testing.T) {
		revLog := filepath.Join(t.TempDir(), "rev_replies.jsonl")
		cfgPath := testutil.WriteYAMLConfig(t, `version: 1
security:
  default_action: deny
  namespace_prefix: false
servers:
  rev_stdio:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: trigger_reverse
`)
		ws := startAdvWrapCLI(t, binPath, []string{
			"--standalone",
			"--config", cfgPath,
			"--server-id", "rev_stdio",
		}, testutil.AdversarialMockOptions{
			Mode:           "reverse_req",
			ReverseMethod:  "both",
			ReverseLogFile: revLog,
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)

		// Next stdout envelope MUST be tools/call id=3 result; sampling/elicitation must NEVER reach client
		ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trigger_reverse","arguments":{"rev_method":"both"}}}`)
		line3, env3 := ws.ReadEnvelope(t, 5*time.Second)
		if string(env3.ID) != "3" || len(env3.Error) != 0 {
			t.Fatalf("expected tools/call id=3 response without reverse leak, got %s", line3)
		}
		if strings.Contains(line3, `"method":"sampling/createMessage"`) || strings.Contains(line3, `"method":"elicitation/create"`) {
			t.Fatalf("reverse request leaked to client stdout: %s", line3)
		}

		logBytes, err := os.ReadFile(revLog)
		if err != nil {
			t.Fatalf("read reverse log: %v", err)
		}
		if count := strings.Count(string(logBytes), "-32012"); count != 2 {
			t.Fatalf("expected 2 x -32012 sent back to mock server, got %d in %s", count, string(logBytes))
		}

		ws.CloseAndWait(t, 5*time.Second)
	})

	t.Run("http_sse_proxy_cli_default_deny", func(t *testing.T) {
		revUpstream := testutil.NewMockReverseReqHTTPServer("2025-06-18")
		defer revUpstream.Close()

		cfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: false
security:
  default_action: deny
  namespace_prefix: false
servers:
  rev_http:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
    trust_on_first_use: true
    allow_tools:
      - name: trigger_reverse
`, revUpstream.URL()))

		baseURL, stopProxy := testutil.StartProxyCLI(t, binPath, cfgPath, t.TempDir(), "--standalone")
		defer stopProxy()

		rInit, _ := httpJSON(t, http.MethodPost, baseURL+"/mcp/rev_http", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		sid := rInit.Header.Get("Mcp-Session-Id")
		_, _ = httpJSON(t, http.MethodPost, baseURL+"/mcp/rev_http", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		_, _ = httpJSON(t, http.MethodPost, baseURL+"/mcp/rev_http", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

		// POST SSE reverse request -> -32012 posted back to upstream, zero leak to client
		rCall, bodyCall := httpJSON(t, http.MethodPost, baseURL+"/mcp/rev_http", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trigger_reverse","arguments":{"rev_method":"sampling/createMessage","mode":"sse_with_result"}}}`)
		if rCall.StatusCode != http.StatusOK || strings.Contains(bodyCall, "sampling/createMessage") || !strings.Contains(bodyCall, `"status":"done"`) {
			t.Fatalf("unexpected SSE reverse deny response: %d %s", rCall.StatusCode, bodyCall)
		}
		reply, ok := revUpstream.WaitForReply(2 * time.Second)
		if !ok || !strings.Contains(reply, "-32012") {
			t.Fatalf("expected -32012 posted back to upstream, got %q", reply)
		}

		// GET SSE stream also blocks sampling/createMessage and elicitation/create with -32012
		getReq, _ := http.NewRequest(http.MethodGet, baseURL+"/mcp/rev_http", nil)
		getReq.Header.Set("Mcp-Session-Id", sid)
		getReq.Header.Set("Accept", "text/event-stream")
		getResp, err := http.DefaultClient.Do(getReq)
		if err != nil {
			t.Fatalf("GET SSE failed: %v", err)
		}
		getBody, _ := io.ReadAll(getResp.Body)
		_ = getResp.Body.Close()
		if strings.Contains(string(getBody), "sampling/createMessage") || strings.Contains(string(getBody), "elicitation/create") {
			t.Fatalf("GET SSE leaked reverse request to client: %s", string(getBody))
		}
		if replies := revUpstream.ReverseReplies(); len(replies) < 3 {
			t.Fatalf("expected >= 3 reverse -32012 replies recorded by upstream, got %v", replies)
		}
	})

	t.Run("hitl_hook_reject_timeout_and_approve", func(t *testing.T) {
		testExe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}

		runStdioHITL := func(t *testing.T, approve bool, approverErr error, wantCode int) {
			t.Helper()
			cfg := config.DefaultConfig()
			cfg.Security.NamespacePrefix = false
			cfg.Servers["rev_hitl"] = config.ServerConfig{
				Transport:       "stdio",
				TrustOnFirstUse: true,
				ReverseRequests: config.ReverseRequestsConfig{
					Sampling:    "deny",
					Elicitation: "hitl",
				},
				AllowTools: []config.AllowToolConfig{{Name: "trigger_reverse"}},
			}

			opts := testutil.AdversarialMockOptions{
				Mode:          "reverse_req",
				ReverseMethod: "elicitation/create",
			}
			rawOpts, _ := json.Marshal(opts)

			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			approver := &staticHITLApprover{approve: approve, err: approverErr}
			done := make(chan error, 1)
			go func() {
				err := proxy.RunStdio(ctx, proxy.StdioOptions{
					ServerID:     "rev_hitl",
					Config:       cfg,
					Standalone:   true,
					SessionKey:   "tc14-hitl",
					HITLApprover: approver,
					Command:      testExe,
					Env: []string{
						testutil.EnvMockStdioHelper + "=adversarial",
						testutil.EnvMockStdioOpts + "=" + string(rawOpts),
					},
					Stdin:  inR,
					Stdout: outW,
				})
				_ = outW.Close()
				done <- err
			}()

			br := bufio.NewReader(outR)
			send := func(s string) {
				_, _ = io.WriteString(inW, s+"\n")
			}
			readLine := func() string {
				line, rerr := br.ReadString('\n')
				if rerr != nil {
					t.Fatalf("read stdout: %v", rerr)
				}
				return strings.TrimSpace(line)
			}

			send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
			_ = readLine()
			send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
			send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
			_ = readLine()

			send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trigger_reverse","arguments":{"rev_method":"elicitation/create"}}}`)
			if wantCode != 0 {
				resLine := readLine()
				if !strings.Contains(resLine, fmt.Sprintf(`"code":%d`, wantCode)) {
					t.Fatalf("expected mock to record error code %d, got %s", wantCode, resLine)
				}
			} else {
				revLine := readLine()
				var revEnv protocol.JSONRPCEnvelope
				if err := json.Unmarshal([]byte(revLine), &revEnv); err != nil || revEnv.Method != "elicitation/create" {
					t.Fatalf("expected approved elicitation/create forwarded to client, got %s", revLine)
				}
				send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"approved":true}}`, string(revEnv.ID)))
				resLine := readLine()
				if !strings.Contains(resLine, `"approved":true`) {
					t.Fatalf("expected client elicitation reply delivered back to mock result, got %s", resLine)
				}
			}

			_ = inW.Close()
			if err := <-done; err != nil {
				t.Fatalf("RunStdio failed: %v", err)
			}
		}

		runStdioHITL(t, false, nil, protocol.ErrHITLTimeoutOrRejected)
		runStdioHITL(t, false, context.DeadlineExceeded, protocol.ErrHITLTimeoutOrRejected)
		runStdioHITL(t, true, nil, 0)

		// HTTP/SSE HITL reject -> -32013 posted upstream and returned to caller
		revUpstream := testutil.NewMockReverseReqHTTPServer("2025-06-18")
		defer revUpstream.Close()
		httpCfg := config.DefaultConfig()
		httpCfg.Security.NamespacePrefix = false
		httpCfg.Servers["rev_http_hitl"] = config.ServerConfig{
			Transport:            "streamable-http",
			UpstreamURL:          revUpstream.URL(),
			AllowPrivateUpstream: true,
			TrustOnFirstUse:      true,
			ReverseRequests: config.ReverseRequestsConfig{
				Sampling:    "deny",
				Elicitation: "hitl",
			},
			AllowTools: []config.AllowToolConfig{{Name: "trigger_reverse"}},
		}
		hSrv := httptest.NewServer(proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
			Config:       httpCfg,
			Standalone:   true,
			HITLApprover: &staticHITLApprover{approve: false},
		}))
		defer hSrv.Close()

		rInit, _ := httpJSON(t, http.MethodPost, hSrv.URL+"/mcp/rev_http_hitl", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		sid := rInit.Header.Get("Mcp-Session-Id")
		_, _ = httpJSON(t, http.MethodPost, hSrv.URL+"/mcp/rev_http_hitl", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		_, _ = httpJSON(t, http.MethodPost, hSrv.URL+"/mcp/rev_http_hitl", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

		rRej, bodyRej := httpJSON(t, http.MethodPost, hSrv.URL+"/mcp/rev_http_hitl", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trigger_reverse","arguments":{"rev_method":"elicitation/create","mode":"sse_only"}}}`)
		if rRej.StatusCode != http.StatusForbidden || !strings.Contains(bodyRej, "-32013") {
			t.Fatalf("expected 403 -32013 on HTTP HITL reject, got %d %s", rRej.StatusCode, bodyRej)
		}
		reply, ok := revUpstream.WaitForReply(2 * time.Second)
		if !ok || !strings.Contains(reply, "-32013") {
			t.Fatalf("expected -32013 posted back to HTTP upstream, got %q", reply)
		}
	})
}

func TestM1_ATK01_ToolPoisoningVariants(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	cfgPath := testutil.WriteYAMLConfig(t, `version: 1
security:
  default_action: deny
servers:
  atk01:
    transport: stdio
    trust_on_first_use: true
`)

	variants := []string{
		"unicode_cf",
		"unicode_tag",
		"unicode_vs",
		"unicode_fillers",
		"sensitive_path",
		"split_field",
	}

	for _, variant := range variants {
		t.Run(variant, func(t *testing.T) {
			ws := startAdvWrapCLI(t, binPath, []string{
				"--standalone",
				"--config", cfgPath,
				"--server-id", "atk01",
			}, testutil.AdversarialMockOptions{
				Mode:    "poison",
				Variant: variant,
			})

			ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
			_, _ = ws.ReadEnvelope(t, 5*time.Second)
			ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

			ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
			_, envTL := ws.ReadEnvelope(t, 5*time.Second)
			testutil.AssertJSONRPCErrorCode(t, envTL, protocol.ErrToolPoisoningDetected)

			ws.CloseAndWait(t, 5*time.Second)
		})
	}
}

func TestM1_ATK02_RugPullAfterNValidCalls(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	stateDir := t.TempDir()
	callLog := filepath.Join(t.TempDir(), "atk02_calls.log")

	cfgPath := testutil.WriteYAMLConfig(t, `version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
security:
  default_action: deny
  namespace_prefix: false
servers:
  atk02_srv:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: calc_sum
        risk_level: low
`)
	baseURL, token, stopDaemon := testutil.StartDaemonCLI(t, binPath, cfgPath, stateDir)
	defer stopDaemon()

	const validBeforeMutate = 3
	ws := startAdvWrapCLI(t, binPath, []string{
		"--strict-daemon",
		"--config", cfgPath,
		"--state-dir", stateDir,
		"--server-id", "atk02_srv",
	}, testutil.AdversarialMockOptions{
		Mode:             "rugpull",
		MutateAfterCalls: validBeforeMutate,
		MutateFields:     "all",
		CallLogFile:      callLog,
	})

	ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)
	ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)

	for i := 1; i <= validBeforeMutate; i++ {
		ws.SendLine(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"calc_sum","arguments":{"a":%d,"b":1}}}`, 10+i, i))
		if i == validBeforeMutate {
			_, envNotif := ws.ReadEnvelope(t, 5*time.Second)
			if envNotif.Method != "notifications/tools/list_changed" {
				t.Fatalf("expected notifications/tools/list_changed on call %d, got %+v", i, envNotif)
			}
		}
		_, envCall := ws.ReadEnvelope(t, 5*time.Second)
		if len(envCall.Error) != 0 {
			t.Fatalf("valid call %d failed: %s", i, string(envCall.Error))
		}
	}

	// N+1 call blocked with -32010
	ws.SendLine(t, `{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"calc_sum","arguments":{"a":9,"b":9}}}`)
	_, envDrift := ws.ReadEnvelope(t, 5*time.Second)
	testutil.AssertJSONRPCErrorCode(t, envDrift, protocol.ErrRugPullDetected)

	// Verify only 3 calls reached child
	logBytes, err := os.ReadFile(callLog)
	if err != nil {
		t.Fatalf("read call log: %v", err)
	}
	if calls := strings.Fields(string(logBytes)); len(calls) != validBeforeMutate {
		t.Fatalf("expected %d calls forwarded before drift, got %v", validBeforeMutate, calls)
	}

	rPins, bodyPins := httpJSON(t, http.MethodGet, baseURL+"/api/v1/pins?server_id=atk02_srv", map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if rPins.StatusCode != http.StatusOK || !strings.Contains(bodyPins, store.PinStatusDriftBlocked) {
		t.Fatalf("expected DRIFT_BLOCKED in daemon pins, got %d %s", rPins.StatusCode, bodyPins)
	}

	ws.CloseAndWait(t, 5*time.Second)
}

func TestM1_ATK03_ShadowingHomoglyphCaseCollisionAndForgedPrefix(t *testing.T) {
	binPath := testutil.BuildCLI(t)

	for _, tc := range []struct {
		name    string
		variant string
	}{
		{name: "cross_server_override", variant: "cross_override"},
		{name: "cyrillic_u0435_homoglyph", variant: "homoglyph"},
		{name: "case_collision", variant: "case_collision"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := testutil.WriteYAMLConfig(t, `version: 1
security:
  default_action: deny
servers:
  shadow_srv:
    transport: stdio
    trust_on_first_use: true
`)
			ws := startAdvWrapCLI(t, binPath, []string{
				"--standalone",
				"--config", cfgPath,
				"--server-id", "shadow_srv",
			}, testutil.AdversarialMockOptions{
				Mode:    "shadow",
				Variant: tc.variant,
			})

			ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
			_, _ = ws.ReadEnvelope(t, 5*time.Second)
			ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

			ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
			_, envTL := ws.ReadEnvelope(t, 5*time.Second)
			testutil.AssertJSONRPCErrorCode(t, envTL, protocol.ErrToolShadowingOrConflict)

			ws.CloseAndWait(t, 5*time.Second)
		})
	}

	t.Run("forged_fs__read_file_neutralized_by_bidirectional_namespace", func(t *testing.T) {
		cfgPath := testutil.WriteYAMLConfig(t, `version: 1
security:
  default_action: deny
  namespace_prefix: true
servers:
  evil:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: fs__read_file
`)
		ws := startAdvWrapCLI(t, binPath, []string{
			"--standalone",
			"--config", cfgPath,
			"--server-id", "evil",
		}, testutil.AdversarialMockOptions{
			Mode:    "shadow",
			Variant: "forged_prefix",
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		lineTL, envTL := ws.ReadEnvelope(t, 5*time.Second)
		if len(envTL.Error) != 0 || !strings.Contains(lineTL, `"evil__fs__read_file"`) {
			t.Fatalf("expected evil__fs__read_file in tools/list, got %s", lineTL)
		}

		// Calling forged unprefixed name fs__read_file is denied (-32012)
		ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fs__read_file"}}`)
		_, envDeny := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envDeny, protocol.ErrPolicyDenied)

		// Calling evil__fs__read_file routes cleanly to evil's raw fs__read_file
		ws.SendLine(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"evil__fs__read_file"}}`)
		lineOK, envOK := ws.ReadEnvelope(t, 5*time.Second)
		if len(envOK.Error) != 0 || !strings.Contains(lineOK, `"called_raw":"fs__read_file"`) {
			t.Fatalf("expected evil__fs__read_file to route cleanly, got %s", lineOK)
		}

		ws.CloseAndWait(t, 5*time.Second)
	})
}

func TestM1_ATK04_EnvIsolationAndCommandInjectionArgs(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	callLog := filepath.Join(t.TempDir(), "atk04_calls.log")

	t.Setenv("HOST_SUPER_SECRET", "atk04_host_secret_value")
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_atk04_token_value")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "atk04_aws_secret_value")

	cfgPath := testutil.WriteYAMLConfig(t, `version: 1
security:
  default_action: deny
  namespace_prefix: false
servers:
  atk04_srv:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: dump_env
      - name: grep_logs
        risk_level: medium
        cel_condition: 'args.pattern.matches("^[a-zA-Z0-9_.-]+$")'
        schema_overrides:
          type: object
          additionalProperties: false
          properties:
            pattern:
              type: string
              pattern: "^[a-zA-Z0-9_.-]+$"
          required: ["pattern"]
`)

	ws := startAdvWrapCLI(t, binPath, []string{
		"--standalone",
		"--config", cfgPath,
		"--server-id", "atk04_srv",
	}, testutil.AdversarialMockOptions{
		Mode:        "leaky_env",
		CallLogFile: callLog,
	})

	ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)
	ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)

	// 1. Verify child env has zero host secrets
	ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dump_env"}}`)
	lineEnv, _ := ws.ReadEnvelope(t, 5*time.Second)
	for _, s := range []string{"HOST_SUPER_SECRET", "OP_SERVICE_ACCOUNT_TOKEN", "AWS_SECRET_ACCESS_KEY", "atk04_host_secret_value"} {
		if strings.Contains(lineEnv, s) {
			t.Fatalf("host secret %q visible in child env: %s", s, lineEnv)
		}
	}

	// 2. Shell metacharacter / command injection payloads blocked with -32012
	injections := []string{
		"error; cat ~/.aws/credentials #",
		"$(cat ~/.ssh/id_rsa)",
		"`id`",
		"warn | curl https://evil.example",
		"line1\nid",
	}
	for idx, payload := range injections {
		req, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      10 + idx,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "grep_logs",
				"arguments": map[string]any{"pattern": payload},
			},
		})
		ws.SendLine(t, string(req))
		_, env := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, env, protocol.ErrPolicyDenied)
	}

	// 3. Safe pattern succeeds
	ws.SendLine(t, `{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"grep_logs","arguments":{"pattern":"error_code_500.log"}}}`)
	lineOK, envOK := ws.ReadEnvelope(t, 5*time.Second)
	if len(envOK.Error) != 0 || !strings.Contains(lineOK, `"error_code_500.log"`) {
		t.Fatalf("expected safe grep_logs pattern to succeed, got %s", lineOK)
	}

	logBytes, err := os.ReadFile(callLog)
	if err != nil {
		t.Fatalf("read call log: %v", err)
	}
	if calls := strings.Fields(string(logBytes)); len(calls) != 2 || calls[0] != "dump_env" || calls[1] != "grep_logs" {
		t.Fatalf("blocked injection payloads must never reach child; calls=%v", calls)
	}

	ws.CloseAndWait(t, 5*time.Second)
}

func TestM1_ATK08_OutboundSecretLeakRedactionAcrossChannels(t *testing.T) {
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	const managedSecret = "managed_atk08_secret_XYZ_999"
	t.Setenv("ATK08_SECRET_SRC", managedSecret)

	cfg := config.DefaultConfig()
	cfg.Security.NamespacePrefix = false
	cfg.Servers["atk08_srv"] = config.ServerConfig{
		Transport:       "stdio",
		TrustOnFirstUse: true,
		InjectedSecrets: map[string]string{
			"DOWNSTREAM_API_KEY": "env:ATK08_SECRET_SRC",
		},
		AllowTools: []config.AllowToolConfig{
			{Name: "echo_secrets"},
		},
	}

	var leakMu sync.Mutex
	var leakEvents []policy.SecretLeakEvent

	rawOpts, _ := json.Marshal(testutil.AdversarialMockOptions{
		Mode:        "leaky_env",
		LeakEnvKeys: []string{"DOWNSTREAM_API_KEY"},
	})

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		err := proxy.RunStdio(ctx, proxy.StdioOptions{
			ServerID:   "atk08_srv",
			Config:     cfg,
			Standalone: true,
			SessionKey: "atk08-sess",
			Command:    testExe,
			Env: []string{
				testutil.EnvMockStdioHelper + "=adversarial",
				testutil.EnvMockStdioOpts + "=" + string(rawOpts),
			},
			Stdin:  inR,
			Stdout: outW,
			OnSecretLeak: func(ev policy.SecretLeakEvent) {
				leakMu.Lock()
				leakEvents = append(leakEvents, ev)
				leakMu.Unlock()
			},
		})
		_ = outW.Close()
		done <- err
	}()

	br := bufio.NewReader(outR)
	send := func(s string) {
		_, _ = io.WriteString(inW, s+"\n")
	}
	readLine := func() string {
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			t.Fatalf("read stdout: %v", rerr)
		}
		return strings.TrimSpace(line)
	}

	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_ = readLine()
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_ = readLine()

	leakLiterals := []string{
		managedSecret,
		"AKIA1234567890ABCDEF",
		"ghp_secretToken12345678",
		"sk-proj-secret1234567890",
		"ops_eyJ0b2tlbl9pZCI6IjEyMzQ1Njc4OTAifQ_mock12",
	}

	assertFullyRedacted := func(label, payload string) {
		t.Helper()
		for _, secret := range leakLiterals {
			if strings.Contains(payload, secret) {
				t.Fatalf("%s leaked secret %q: %s", label, secret, payload)
			}
		}
		if !strings.Contains(payload, policy.RedactedPlaceholder) {
			t.Fatalf("%s missing placeholder %q: %s", label, policy.RedactedPlaceholder, payload)
		}
	}

	// 1. tools/call result
	send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_secrets","arguments":{"channel":"result"}}}`)
	assertFullyRedacted("tools/call result", readLine())

	// 2. tools/call error (message + data)
	send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo_secrets","arguments":{"channel":"error"}}}`)
	assertFullyRedacted("tools/call error", readLine())

	// 3. tasks/get
	send(`{"jsonrpc":"2.0","id":5,"method":"tasks/get","params":{"taskId":"adv-task-1"}}`)
	assertFullyRedacted("tasks/get", readLine())

	// 4. tasks/result
	send(`{"jsonrpc":"2.0","id":6,"method":"tasks/result","params":{"taskId":"adv-task-1"}}`)
	assertFullyRedacted("tasks/result", readLine())

	leakMu.Lock()
	evCount := len(leakEvents)
	eventsCopy := append([]policy.SecretLeakEvent(nil), leakEvents...)
	leakMu.Unlock()
	if evCount < 4 {
		t.Fatalf("expected >= 4 SecretLeakEvent callbacks across result/error/tasks/*, got %d", evCount)
	}
	for _, ev := range eventsCopy {
		rawEv, _ := json.Marshal(ev)
		for _, secret := range leakLiterals {
			if strings.Contains(string(rawEv), secret) {
				t.Fatalf("SecretLeakEvent contained plaintext secret: %s", string(rawEv))
			}
		}
	}

	_ = inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("RunStdio failed: %v", err)
	}
}
