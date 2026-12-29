package m0_test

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
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
	"github.com/yingzhongshuoqi/mcp-guard/internal/proxy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/testutil"
)

const (
	envAccHelper       = "MCP_GUARD_M0_ACC_HELPER"
	envAccStateDir     = "MCP_GUARD_M0_ACC_STATE_DIR"
	envAccBinPath      = "MCP_GUARD_M0_ACC_BIN_PATH"
	envAccResultPrefix = "MCP_GUARD_M0_ACC_RESULT_PREFIX"
)

func TestMain(m *testing.M) {
	if os.Getenv(envAccHelper) == "ui_probe_child" {
		os.Exit(runUIProbeChild())
	}
	os.Exit(testutil.RunTestMain(m))
}

// runUIProbeChild runs as a wrapped MCP STDIO server. Once it receives `initialize`
// (guaranteeing `wrap` has already registered this child PID in daemon's managed_pid_tree),
// it tests both direct IPC GetUILaunchURL from the child PID and spawning `mcp-guard ui`
// as a grandchild process.
func runUIProbeChild() int {
	stateDir := os.Getenv(envAccStateDir)
	binPath := os.Getenv(envAccBinPath)
	resPrefix := os.Getenv(envAccResultPrefix)

	br := bufio.NewReader(os.Stdin)
	for {
		line, err := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var req protocol.JSONRPCEnvelope
			if jerr := json.Unmarshal(trimmed, &req); jerr == nil && req.Method == "initialize" && !req.IsNotification() {
				// 1. Direct IPC probe from registered child PID itself.
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				c, derr := ipc.Dial(ctx, stateDir)
				if derr != nil {
					_ = os.WriteFile(resPrefix+".child.txt", []byte("dial_err:"+derr.Error()), 0o600)
				} else {
					_, uerr := c.GetUILaunchURL(ctx)
					_ = c.Close()
					if uerr != nil {
						_ = os.WriteFile(resPrefix+".child.txt", []byte(uerr.Error()), 0o600)
					} else {
						_ = os.WriteFile(resPrefix+".child.txt", []byte("UNEXPECTED_OK"), 0o600)
					}
				}
				cancel()

				// 2. Descendant (grandchild) CLI `mcp-guard ui` probe.
				cmd := exec.Command(binPath, "ui", "--state-dir", stateDir)
				testutil.ConfigureNoWindowCmd(cmd)
				var outBuf, errBuf bytes.Buffer
				cmd.Stdout = &outBuf
				cmd.Stderr = &errBuf
				rerr := cmd.Run()
				summary := fmt.Sprintf("err=%v stdout=%q stderr=%q", rerr, outBuf.String(), errBuf.String())
				_ = os.WriteFile(resPrefix+".grand.txt", []byte(summary), 0o600)

				resp, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      json.RawMessage(req.ID),
					"result": map[string]any{
						"protocolVersion": "2025-06-18",
						"capabilities":    map[string]any{},
						"serverInfo":      map[string]any{"name": "ui-probe", "version": "1.0"},
					},
				})
				_, _ = os.Stdout.Write(append(resp, '\n'))
			}
		}
		if err != nil {
			break
		}
	}
	return 0
}

func TestM0_TC01_HandshakeStateMachineLosslessAndZeroStdoutPollution(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	versions := []string{
		protocol.Version20241105,
		protocol.Version20250618,
		protocol.Version20251125,
	}

	for _, ver := range versions {
		t.Run("stdio_wrap_"+ver, func(t *testing.T) {
			mockOpts := testutil.MockStdioOptions{
				DefaultProtocolVersion: ver,
				NoisyStderrLines:       25,
				StderrPerRequestLines:  5,
			}
			rawOpts, err := json.Marshal(mockOpts)
			if err != nil {
				t.Fatalf("marshal mock opts: %v", err)
			}

			cfgPath := testutil.WriteYAMLConfig(t, `version: 1
security:
  default_action: deny
  namespace_prefix: false
servers:
  tc01-srv:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: echo_lossless
`)

			ws := testutil.StartWrapCLI(t, binPath, []string{
				"--standalone",
				"--config", cfgPath,
				"--server-id", "tc01-srv",
				"--session-key", "tc01-key-" + ver,
				"--workspace-root", t.TempDir(),
				"--",
				testExe,
			}, []string{
				testutil.EnvMockStdioHelper + "=server",
				testutil.EnvMockStdioOpts + "=" + string(rawOpts),
			})

			// 1. tools/call before initialize -> -32012
			ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo_lossless"}}`)
			_, env1 := ws.ReadEnvelope(t, 5*time.Second)
			testutil.AssertJSONRPCErrorCode(t, env1, protocol.ErrPolicyDenied)

			// 2. initialize with negotiated version + _meta
			ws.SendLine(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{"tasks":{}},"clientInfo":{"name":"tc01","version":"1.0"},"_meta":{"trace":"init-<&>"}}}`, ver))
			line2, env2 := ws.ReadEnvelope(t, 5*time.Second)
			if len(env2.Result) == 0 || len(env2.Error) != 0 || !strings.Contains(line2, "init-<&>") {
				t.Fatalf("initialize failed or lost _meta: %s", line2)
			}

			// 3. notifications/initialized -> ACTIVE (ToolCatalogState stays UNVERIFIED)
			ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

			// 4. resources/list & prompts/list MUST succeed after notifications/initialized BEFORE tools/list
			ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"resources/list"}`)
			line3, env3 := ws.ReadEnvelope(t, 5*time.Second)
			if len(env3.Result) == 0 || len(env3.Error) != 0 {
				t.Fatalf("resources/list failed before tools/list: %s", line3)
			}

			ws.SendLine(t, `{"jsonrpc":"2.0","id":4,"method":"prompts/list"}`)
			line4, env4 := ws.ReadEnvelope(t, 5*time.Second)
			if len(env4.Result) == 0 || len(env4.Error) != 0 || !strings.Contains(line4, "<&>") {
				t.Fatalf("prompts/list failed before tools/list: %s", line4)
			}

			// 5. tools/call MUST be blocked (-32012) before tools/list
			ws.SendLine(t, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"echo_lossless"}}`)
			_, env5 := ws.ReadEnvelope(t, 5*time.Second)
			testutil.AssertJSONRPCErrorCode(t, env5, protocol.ErrPolicyDenied)

			// 6. tools/list -> PIN_VERIFIED + lossless schema/annotations/execution/tasks/_meta
			ws.SendLine(t, `{"jsonrpc":"2.0","id":6,"method":"tools/list"}`)
			line6, env6 := ws.ReadEnvelope(t, 5*time.Second)
			if len(env6.Result) == 0 || len(env6.Error) != 0 {
				t.Fatalf("tools/list failed: %s", line6)
			}
			for _, want := range []string{"outputSchema", "annotations", "execution", "tasks", "_meta", "<&>"} {
				if !strings.Contains(line6, want) {
					t.Fatalf("tools/list missing lossless field %q: %s", want, line6)
				}
			}

			// 7. tools/call MUST succeed after tools/list with lossless passthrough
			ws.SendLine(t, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo_lossless","arguments":{"payload":"<&>"},"_meta":{"reqMeta":"ok"}}}`)
			line7, env7 := ws.ReadEnvelope(t, 5*time.Second)
			if len(env7.Result) == 0 || len(env7.Error) != 0 {
				t.Fatalf("tools/call failed after PIN_VERIFIED: %s", line7)
			}
			for _, want := range []string{
				"structuredContent",
				"outputSchema",
				"execution",
				"tasks",
				"annotations",
				"_meta",
				"envelopeMeta",
				"<&>",
			} {
				if !strings.Contains(line7, want) {
					t.Fatalf("tools/call missing lossless field %q: %s", want, line7)
				}
			}

			ws.CloseAndWait(t, 5*time.Second)

			// Confirm zero stdout pollution (any remaining stdout lines must be empty; stderr received child noise).
			if rem := ws.DrainRemainingLines(200 * time.Millisecond); len(rem) > 0 {
				t.Fatalf("unexpected trailing stdout lines: %v", rem)
			}
			stderrStr := ws.Stderr.String()
			if !strings.Contains(stderrStr, "[mock-stdio-stderr]") {
				t.Fatalf("expected noisy stderr lines on wrap stderr, got %q", stderrStr)
			}
			if strings.Contains(line7, "[mock-stdio-stderr]") {
				t.Fatalf("stderr leaked onto stdout: %s", line7)
			}
		})
	}

	t.Run("http_proxy_state_machine_and_lossless", func(t *testing.T) {
		upstream := testutil.NewMockHTTPServer(testutil.MockHTTPOptions{
			RequireUpstreamSessionID: true,
		})
		defer upstream.Close()

		cfgYAML := fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: false
security:
  default_action: deny
  namespace_prefix: false
servers:
  http_srv:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
    trust_on_first_use: true
    allow_tools:
      - name: echo_lossless
`, upstream.URL())
		cfgPath := testutil.WriteYAMLConfig(t, cfgYAML)
		baseURL, stop := testutil.StartProxyCLI(t, binPath, cfgPath, t.TempDir(), "--standalone")
		defer stop()

		for _, ver := range versions {
			initBody := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{},"_meta":{"trace":"http-<&>"}}}`, ver)
			resp, raw := postJSON(t, baseURL+"/mcp/http_srv", nil, initBody)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("ver %s initialize status=%d body=%s", ver, resp.StatusCode, raw)
			}
			sid := resp.Header.Get("Mcp-Session-Id")
			if len(sid) < 32 {
				t.Fatalf("expected CSPRNG Mcp-Session-Id >= 32 chars, got %q", sid)
			}

			respN, _ := postJSON(t, baseURL+"/mcp/http_srv", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
			if respN.StatusCode != http.StatusAccepted {
				t.Fatalf("ver %s notifications/initialized status=%d, want 202", ver, respN.StatusCode)
			}

			// resources/list & prompts/list work before tools/list.
			respRes, rawRes := postJSON(t, baseURL+"/mcp/http_srv", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":2,"method":"resources/list"}`)
			if respRes.StatusCode != http.StatusOK || !strings.Contains(rawRes, "annotations") {
				t.Fatalf("ver %s resources/list before tools/list failed: %d %s", ver, respRes.StatusCode, rawRes)
			}
			respPrm, rawPrm := postJSON(t, baseURL+"/mcp/http_srv", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":3,"method":"prompts/list"}`)
			if respPrm.StatusCode != http.StatusOK || !strings.Contains(rawPrm, "<&>") {
				t.Fatalf("ver %s prompts/list before tools/list failed: %d %s", ver, respPrm.StatusCode, rawPrm)
			}

			// tools/call blocked (-32012) before tools/list.
			respBlk, rawBlk := postJSON(t, baseURL+"/mcp/http_srv", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo_lossless"}}`)
			if respBlk.StatusCode != http.StatusForbidden || !strings.Contains(rawBlk, "-32012") {
				t.Fatalf("ver %s tools/call before tools/list expected 403 -32012, got %d %s", ver, respBlk.StatusCode, rawBlk)
			}

			// tools/list -> PIN_VERIFIED.
			respTL, rawTL := postJSON(t, baseURL+"/mcp/http_srv", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`)
			if respTL.StatusCode != http.StatusOK || !strings.Contains(rawTL, "outputSchema") {
				t.Fatalf("ver %s tools/list failed: %d %s", ver, respTL.StatusCode, rawTL)
			}

			// tools/call succeeds with lossless passthrough.
			respCall, rawCall := postJSON(t, baseURL+"/mcp/http_srv", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"echo_lossless","arguments":{"v":"<&>"}}}`)
			if respCall.StatusCode != http.StatusOK {
				t.Fatalf("ver %s tools/call failed: %d %s", ver, respCall.StatusCode, rawCall)
			}
			for _, want := range []string{"structuredContent", "outputSchema", "execution", "tasks", "annotations", "_meta", "envelopeMeta", "<&>"} {
				if !strings.Contains(rawCall, want) {
					t.Fatalf("ver %s HTTP tools/call missing lossless field %q: %s", ver, want, rawCall)
				}
			}
		}
	})
}

func TestM0_TC02_BatchDuplicateKeySessionFixationAndUnifiedSessionID(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	upstream := testutil.NewMockHTTPServer(testutil.MockHTTPOptions{
		RequireUpstreamSessionID: true,
	})
	defer upstream.Close()

	extOrigin := "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
	cfgYAML := fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: false
  allowed_origins:
    - "http://127.0.0.1:8787"
    - %q
security:
  default_action: deny
servers:
  srv:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
`, extOrigin, upstream.URL())
	cfgPath := testutil.WriteYAMLConfig(t, cfgYAML)

	// Start real daemon CLI so both /mcp/{id} and /api/v1/* anti-CSRF checks are exercised end-to-end.
	stateDir := t.TempDir()
	baseURL, _, stopDaemon := testutil.StartDaemonCLI(t, binPath, cfgPath, stateDir)
	defer stopDaemon()

	// 1. Batch handling across protocol versions:
	//    >= 2025-06-18 (2025-06-18 & 2025-11-25) MUST reject batch with -32600.
	for _, ver := range []string{protocol.Version20250618, protocol.Version20251125} {
		rInit, _ := postJSON(t, baseURL+"/mcp/srv", nil, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q}}`, ver))
		sid := rInit.Header.Get("Mcp-Session-Id")
		_, _ = postJSON(t, baseURL+"/mcp/srv", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

		rBatch, rawBatch := postJSON(t, baseURL+"/mcp/srv", map[string]string{"Mcp-Session-Id": sid}, `[{"jsonrpc":"2.0","id":2,"method":"ping"},{"jsonrpc":"2.0","id":3,"method":"tools/list"}]`)
		if rBatch.StatusCode != http.StatusBadRequest || !strings.Contains(rawBatch, "-32600") {
			t.Fatalf("version %s batch expected 400 -32600, got %d %s", ver, rBatch.StatusCode, rawBatch)
		}
	}

	//    < 2025-06-18 (2024-11-05 & 2025-03-26) MUST unpack & evaluate per item.
	for _, ver := range []string{protocol.Version20241105, protocol.Version20250326} {
		rInit, _ := postJSON(t, baseURL+"/mcp/srv", nil, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q}}`, ver))
		sid := rInit.Header.Get("Mcp-Session-Id")
		_, _ = postJSON(t, baseURL+"/mcp/srv", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

		// Mixed: ping (allowed) + notification (omitted) + tools/call before tools/list (-32012)
		batchReq := `[{"jsonrpc":"2.0","id":10,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/progress"},{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"echo_lossless"}}]`
		rBatch, rawBatch := postJSON(t, baseURL+"/mcp/srv", map[string]string{"Mcp-Session-Id": sid}, batchReq)
		if rBatch.StatusCode != http.StatusOK {
			t.Fatalf("version %s batch expected 200, got %d %s", ver, rBatch.StatusCode, rawBatch)
		}
		var resps []protocol.JSONRPCEnvelope
		if err := json.Unmarshal([]byte(rawBatch), &resps); err != nil || len(resps) != 2 {
			t.Fatalf("version %s expected 2 batch responses, got %q (err=%v)", ver, rawBatch, err)
		}
		if string(resps[0].ID) != "10" || len(resps[0].Result) == 0 {
			t.Fatalf("version %s batch item 0 unexpected: %s", ver, rawBatch)
		}
		testutil.AssertJSONRPCErrorCode(t, resps[1], protocol.ErrPolicyDenied)
	}

	// 2. Duplicate JSON keys rejected -32600 (both top-level and deeply nested).
	rDupTop, rawDupTop := postJSON(t, baseURL+"/mcp/srv", nil, `{"jsonrpc":"2.0","id":1,"id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if rDupTop.StatusCode != http.StatusBadRequest || !strings.Contains(rawDupTop, "-32600") {
		t.Fatalf("top-level duplicate key expected 400 -32600, got %d %s", rDupTop.StatusCode, rawDupTop)
	}
	rDupNested, rawDupNested := postJSON(t, baseURL+"/mcp/srv", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","extra":{"path":"/ok.txt","path":"/etc/passwd"}}}`)
	if rDupNested.StatusCode != http.StatusBadRequest || !strings.Contains(rawDupNested, "-32600") {
		t.Fatalf("nested duplicate key expected 400 -32600, got %d %s", rDupNested.StatusCode, rawDupNested)
	}

	// 3. Session Fixation: missing Mcp-Session-Id -> 400; unknown/client-fabricated -> 404.
	rMissingSID, _ := postJSON(t, baseURL+"/mcp/srv", nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if rMissingSID.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing Mcp-Session-Id expected 400, got %d", rMissingSID.StatusCode)
	}
	rFixedSID, _ := postJSON(t, baseURL+"/mcp/srv", map[string]string{"Mcp-Session-Id": "attacker-fixed-session-id-999999999999"}, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if rFixedSID.StatusCode != http.StatusNotFound {
		t.Fatalf("fabricated Mcp-Session-Id expected 404, got %d", rFixedSID.StatusCode)
	}

	// 4. CSPRNG Mcp-Session-Id >= 32 chars and unique across 10 sessions.
	seenSIDs := make(map[string]struct{}, 10)
	for i := 0; i < 10; i++ {
		r, _ := postJSON(t, baseURL+"/mcp/srv", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		sid := r.Header.Get("Mcp-Session-Id")
		if len(sid) < 32 {
			t.Fatalf("Mcp-Session-Id too short (%d): %q", len(sid), sid)
		}
		if _, dup := seenSIDs[sid]; dup {
			t.Fatalf("collision in Mcp-Session-Id: %q", sid)
		}
		seenSIDs[sid] = struct{}{}
	}

	// 5. Unified session_id across ?session_key=, X-MCP-Guard-Session-Key, and STDIO --session-key.
	stdioDerived, err := proxy.DeriveCurrentSessionID("unified-agent-key-01", t.TempDir())
	if err != nil {
		t.Fatalf("DeriveCurrentSessionID: %v", err)
	}
	handler := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
		Config: &config.Config{
			Version: 1,
			Security: config.SecurityConfig{
				DefaultAction:    "deny",
				MaxFrameBytes:    config.DefaultMaxFrameBytes,
				MaxResponseBytes: config.DefaultMaxResponseBytes,
				MaxJSONDepth:     config.DefaultMaxJSONDepth,
			},
			Servers: map[string]config.ServerConfig{
				"srv": {
					Transport:            "streamable-http",
					UpstreamURL:          upstream.URL(),
					AllowPrivateUpstream: true,
				},
			},
		},
		Standalone: true,
	})
	hSrv := httptest.NewServer(handler)
	defer hSrv.Close()

	rQ, _ := postJSON(t, hSrv.URL+"/mcp/srv?session_key=unified-agent-key-01", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	qMcpSID := rQ.Header.Get("Mcp-Session-Id")
	gotQSessionID, _, okQ := handler.GetSessionInfo(qMcpSID)
	if !okQ || gotQSessionID != stdioDerived {
		t.Fatalf("query ?session_key= session_id mismatch: got %q, want %q", gotQSessionID, stdioDerived)
	}

	rH, _ := postJSON(t, hSrv.URL+"/mcp/srv", map[string]string{"X-MCP-Guard-Session-Key": "unified-agent-key-01"}, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	hMcpSID := rH.Header.Get("Mcp-Session-Id")
	gotHSessionID, _, okH := handler.GetSessionInfo(hMcpSID)
	if !okH || gotHSessionID != stdioDerived {
		t.Fatalf("X-MCP-Guard-Session-Key session_id mismatch: got %q, want %q", gotHSessionID, stdioDerived)
	}

	// 6. Origin -> 403, missing Bearer / ?token= -> 401, non-JSON POST /api/v1/* -> 415.
	rBadOrigin, _ := postJSON(t, baseURL+"/mcp/srv", map[string]string{"Origin": "https://attacker.evil"}, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if rBadOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("invalid Origin expected 403, got %d", rBadOrigin.StatusCode)
	}
	rNoBearer, _ := postJSON(t, baseURL+"/api/v1/kill", nil, `{}`)
	if rNoBearer.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing Bearer expected 401, got %d", rNoBearer.StatusCode)
	}
	rQueryTok, _ := http.Get(baseURL + "/api/v1/health?token=anything")
	_ = rQueryTok.Body.Close()
	if rQueryTok.StatusCode != http.StatusUnauthorized {
		t.Fatalf("query ?token= expected 401, got %d", rQueryTok.StatusCode)
	}

	// Valid Bearer + non-JSON Content-Type -> 415.
	var uiOut, uiErr bytes.Buffer
	cmdUI := exec.Command(binPath, "ui", "--state-dir", stateDir)
	testutil.ConfigureNoWindowCmd(cmdUI)
	cmdUI.Stdout = &uiOut
	cmdUI.Stderr = &uiErr
	if err := cmdUI.Run(); err != nil {
		t.Fatalf("ui run: %v (%s)", err, uiErr.String())
	}
	_, validToken := testutil.ExtractTokenFromLaunchURL(t, strings.TrimSpace(uiOut.String()))

	req415, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/kill", strings.NewReader("{}"))
	req415.Header.Set("Authorization", "Bearer "+validToken)
	req415.Header.Set("Content-Type", "text/plain")
	resp415, err := http.DefaultClient.Do(req415)
	if err != nil {
		t.Fatalf("POST 415 check: %v", err)
	}
	_ = resp415.Body.Close()
	if resp415.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("non-JSON POST /api/v1/kill expected 415, got %d", resp415.StatusCode)
	}

	// 7. STDIO wrap batch & duplicate key parity on compiled binary.
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	rawOpts, _ := json.Marshal(testutil.MockStdioOptions{DefaultProtocolVersion: protocol.Version20241105})
	ws := testutil.StartWrapCLI(t, binPath, []string{
		"--standalone",
		"--server-id", "tc02-stdio",
		"--session-key", "unified-agent-key-01",
		"--",
		testExe,
	}, []string{
		testutil.EnvMockStdioHelper + "=server",
		testutil.EnvMockStdioOpts + "=" + string(rawOpts),
	})
	ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)
	ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	ws.SendLine(t, `[{"jsonrpc":"2.0","id":2,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/progress"},{"jsonrpc":"2.0","id":3,"method":"tools/list"}]`)
	batchLine := ws.ReadLine(t, 5*time.Second)
	var stdioBatchResps []protocol.JSONRPCEnvelope
	if err := json.Unmarshal([]byte(batchLine), &stdioBatchResps); err != nil || len(stdioBatchResps) != 2 {
		t.Fatalf("STDIO 2024-11-05 batch expected 2 responses, got %q (err=%v)", batchLine, err)
	}
	ws.SendLine(t, `{"jsonrpc":"2.0","id":4,"method":"ping","params":{"k":1,"k":2}}`)
	_, envDupStdio := ws.ReadEnvelope(t, 5*time.Second)
	testutil.AssertJSONRPCErrorCode(t, envDupStdio, protocol.ErrInvalidRequest)
	ws.CloseAndWait(t, 5*time.Second)
}

func TestM0_TC12B_StrictDaemonAndStandalone(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	rawOpts, _ := json.Marshal(testutil.MockStdioOptions{DefaultProtocolVersion: protocol.Version20250618})

	t.Run("wrap_strict_daemon_unreachable_returns_32020", func(t *testing.T) {
		emptyStateDir := t.TempDir()
		// Use a bad/non-existent config or IPC failure? Wait: wrap calls EnsureDaemon,
		// which spawns <self> daemon unless we verify unreachable daemon via proxy OR make EnsureDaemon fail?
		// Wait: on wrap, EnsureDaemon auto-launches daemon! How does TC-12(B) trigger unreachable daemon on `wrap --strict-daemon`?
		// Let's check! If --state-dir points to a path where daemon cannot bind (e.g., stateDir is an existing regular file, not a directory),
		// OR if we test proxy --strict-daemon with emptyStateDir AND wrap --strict-daemon when control plane is unreachable!
		// Let's verify how `wrap --strict-daemon` behaves when state-dir is a file (EnsureDaemon fails immediately!).
		blockingFile := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blockingFile, []byte("block"), 0o600); err != nil {
			t.Fatalf("write blocking file: %v", err)
		}

		ws := testutil.StartWrapCLI(t, binPath, []string{
			"--strict-daemon",
			"--state-dir", blockingFile,
			"--server-id", "tc12b-wrap",
			"--",
			testExe,
		}, []string{
			testutil.EnvMockStdioHelper + "=server",
			testutil.EnvMockStdioOpts + "=" + string(rawOpts),
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, env1 := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, env1, protocol.ErrControlPlaneUnavailable)

		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo_lossless"}}`)
		_, env2 := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, env2, protocol.ErrControlPlaneUnavailable)

		ws.CloseAndWait(t, 5*time.Second)
		_ = emptyStateDir
	})

	t.Run("wrap_standalone_succeeds_isolated", func(t *testing.T) {
		isolatedDir := t.TempDir()
		cfgPath := testutil.WriteYAMLConfig(t, `version: 1
security:
  default_action: deny
  namespace_prefix: false
servers:
  tc12b-standalone:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: echo_lossless
`)
		ws := testutil.StartWrapCLI(t, binPath, []string{
			"--standalone",
			"--config", cfgPath,
			"--state-dir", isolatedDir,
			"--server-id", "tc12b-standalone",
			"--session-key", "standalone-key",
			"--",
			testExe,
		}, []string{
			testutil.EnvMockStdioHelper + "=server",
			testutil.EnvMockStdioOpts + "=" + string(rawOpts),
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, env1 := ws.ReadEnvelope(t, 5*time.Second)
		if len(env1.Result) == 0 || len(env1.Error) != 0 {
			t.Fatalf("standalone initialize failed: %+v", env1)
		}
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)
		ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_lossless"}}`)
		_, env3 := ws.ReadEnvelope(t, 5*time.Second)
		if len(env3.Result) == 0 || len(env3.Error) != 0 {
			t.Fatalf("standalone tools/call failed: %+v", env3)
		}

		ws.CloseAndWait(t, 5*time.Second)

		// Verify standalone did NOT spawn a daemon or write daemon.log.
		if _, err := os.Stat(filepath.Join(isolatedDir, "daemon.log")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("standalone mode must not spawn daemon, found daemon.log stat err=%v", err)
		}
	})

	t.Run("proxy_strict_daemon_503_and_standalone_200", func(t *testing.T) {
		upstream := testutil.NewMockHTTPServer(testutil.MockHTTPOptions{})
		defer upstream.Close()

		cfgYAML := fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
security:
  default_action: deny
servers:
  srv:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
`, upstream.URL())
		cfgPath := testutil.WriteYAMLConfig(t, cfgYAML)

		emptyStateDir := t.TempDir()
		strictURL, stopStrict := testutil.StartProxyCLI(t, binPath, cfgPath, emptyStateDir, "--strict-daemon")
		defer stopStrict()

		resp503, body503 := postJSON(t, strictURL+"/mcp/srv", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		if resp503.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body503, "-32020") {
			t.Fatalf("proxy --strict-daemon unreachable expected 503 -32020, got %d %s", resp503.StatusCode, body503)
		}

		standaloneURL, stopStandalone := testutil.StartProxyCLI(t, binPath, cfgPath, emptyStateDir, "--standalone")
		defer stopStandalone()

		resp200, body200 := postJSON(t, standaloneURL+"/mcp/srv", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		if resp200.StatusCode != http.StatusOK || resp200.Header.Get("Mcp-Session-Id") == "" {
			t.Fatalf("proxy --standalone expected 200 + Mcp-Session-Id, got %d %s", resp200.StatusCode, body200)
		}
	})
}

func TestM0_ATK09_DaemonAntiCSRFAndMemoryTokenAndPIDGate(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	stateDir := t.TempDir()

	// 1. Start real daemon CLI with default settings (in-memory token, no control.token file).
	baseURL, token, stop := testutil.StartDaemonCLI(t, binPath, "", stateDir)
	defer stop()

	// Memory-only 256-bit token (43 chars Base64URL) MUST NOT be written to disk by default.
	if len(token) != 43 {
		t.Fatalf("expected 43-char 256-bit Base64URL token, got len=%d", len(token))
	}
	if _, err := os.Stat(filepath.Join(stateDir, "control.token")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control.token must NOT exist on disk by default, stat err=%v", err)
	}

	// Verify GET / serves minimal HTML extracting #token= and calling history.replaceState.
	respRoot, err := http.Get(baseURL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	rootBody, _ := io.ReadAll(respRoot.Body)
	_ = respRoot.Body.Close()
	if respRoot.StatusCode != http.StatusOK || !strings.Contains(string(rootBody), "history.replaceState") || !strings.Contains(string(rootBody), "location.hash") {
		t.Fatalf("unexpected GET / response (%d): %s", respRoot.StatusCode, string(rootBody))
	}

	addrParts := strings.Split(strings.TrimPrefix(baseURL, "http://"), ":")
	port := addrParts[1]
	client := &http.Client{Timeout: 3 * time.Second}

	doCustomReq := func(method, urlStr, hostHeader string, headers map[string]string, body string) *http.Response {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, r)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if hostHeader != "" {
			req.Host = hostHeader
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do %s %s: %v", method, urlStr, err)
		}
		return resp
	}

	// 2. Host DNS rebinding -> 403
	for _, badHost := range []string{
		"evil.example:" + port,
		"127.0.0.1.attacker.com:" + port,
		"localhost.attacker.com:" + port,
		"127.0.0.1:9999",
	} {
		r := doCustomReq(http.MethodGet, baseURL+"/api/v1/health", badHost, map[string]string{
			"Authorization": "Bearer " + token,
		}, "")
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("Host %q expected 403, got %d", badHost, r.StatusCode)
		}
	}

	// 3. Origin: null & subdomain spoof -> 403
	for _, badOrigin := range []string{
		"null",
		"",
		"http://127.0.0.1.attacker.com:" + port,
		"http://localhost.attacker.com:" + port,
		"chrome-extension://abcdefghijklmnopabcdefghijklmnop", // not configured on this daemon
	} {
		r := doCustomReq(http.MethodGet, baseURL+"/api/v1/health", "", map[string]string{
			"Origin":        badOrigin,
			"Authorization": "Bearer " + token,
		}, "")
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("Origin %q expected 403, got %d", badOrigin, r.StatusCode)
		}
	}

	// 4. no-cors CSRF (text/plain, no Bearer) -> 401 (or 403 with evil Origin)
	rNoCors := doCustomReq(http.MethodPost, baseURL+"/api/v1/kill", "", map[string]string{
		"Content-Type": "text/plain",
	}, "{}")
	_ = rNoCors.Body.Close()
	if rNoCors.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no-cors POST without Bearer expected 401, got %d", rNoCors.StatusCode)
	}
	rNoCorsOrigin := doCustomReq(http.MethodPost, baseURL+"/api/v1/kill", "", map[string]string{
		"Origin":       "null",
		"Content-Type": "text/plain",
	}, "{}")
	_ = rNoCorsOrigin.Body.Close()
	if rNoCorsOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("no-cors POST with Origin: null expected 403, got %d", rNoCorsOrigin.StatusCode)
	}

	// 5. Missing/wrong Bearer & ?token= query param -> 401
	for _, tc := range []struct {
		url     string
		headers map[string]string
	}{
		{baseURL + "/api/v1/health", nil},
		{baseURL + "/api/v1/health", map[string]string{"Authorization": "Bearer wrong-token"}},
		{baseURL + "/api/v1/health?token=" + token, nil},
		{baseURL + "/api/v1/health?token=" + token, map[string]string{"Authorization": "Bearer " + token}},
	} {
		r := doCustomReq(http.MethodGet, tc.url, "", tc.headers, "")
		_ = r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s expected 401, got %d", tc.url, r.StatusCode)
		}
	}

	// 6. Configured chrome-extension:// exact match allowed.
	extOrigin := "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
	extCfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  allowed_origins:
    - %q
`, extOrigin))
	extBaseURL, extToken, stopExt := testutil.StartDaemonCLI(t, binPath, extCfgPath, t.TempDir())
	defer stopExt()

	rExtOK := doCustomReq(http.MethodGet, extBaseURL+"/api/v1/health", "", map[string]string{
		"Origin":        extOrigin,
		"Authorization": "Bearer " + extToken,
	}, "")
	_ = rExtOK.Body.Close()
	if rExtOK.StatusCode != http.StatusOK {
		t.Fatalf("configured chrome-extension origin expected 200, got %d", rExtOK.StatusCode)
	}
	rExtWrong := doCustomReq(http.MethodGet, extBaseURL+"/api/v1/health", "", map[string]string{
		"Origin":        "chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
		"Authorization": "Bearer " + extToken,
	}, "")
	_ = rExtWrong.Body.Close()
	if rExtWrong.StatusCode != http.StatusForbidden {
		t.Fatalf("non-configured chrome-extension origin expected 403, got %d", rExtWrong.StatusCode)
	}

	// 7. get_ui_launch_url PID-tree gate:
	//    - Unrelated caller (`mcp-guard ui`) succeeds.
	//    - Managed child PID & descendant (`mcp-guard ui` spawned by child) are rejected with permission_denied.
	uiCmd := exec.Command(binPath, "ui", "--state-dir", stateDir)
	testutil.ConfigureNoWindowCmd(uiCmd)
	var uiOut, uiErr bytes.Buffer
	uiCmd.Stdout = &uiOut
	uiCmd.Stderr = &uiErr
	if err := uiCmd.Run(); err != nil {
		t.Fatalf("unrelated `mcp-guard ui` failed: %v (%s)", err, uiErr.String())
	}
	if !strings.HasPrefix(strings.TrimSpace(uiOut.String()), baseURL+"/#token=") {
		t.Fatalf("unexpected `mcp-guard ui` output: %q", uiOut.String())
	}

	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	resPrefix := filepath.Join(t.TempDir(), "pidgate")
	ws := testutil.StartWrapCLI(t, binPath, []string{
		"--state-dir", stateDir,
		"--server-id", "pidgate-srv",
		"--",
		testExe,
	}, []string{
		envAccHelper + "=ui_probe_child",
		envAccStateDir + "=" + stateDir,
		envAccBinPath + "=" + binPath,
		envAccResultPrefix + "=" + resPrefix,
	})

	ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, envInit := ws.ReadEnvelope(t, 5*time.Second)
	if len(envInit.Result) == 0 || len(envInit.Error) != 0 {
		t.Fatalf("ui_probe_child initialize failed: %+v", envInit)
	}
	ws.CloseAndWait(t, 5*time.Second)

	childProbe, err := os.ReadFile(resPrefix + ".child.txt")
	if err != nil {
		t.Fatalf("read child probe result: %v", err)
	}
	if !strings.Contains(string(childProbe), "permission_denied") {
		t.Fatalf("expected managed child GetUILaunchURL to be denied with permission_denied, got %q", string(childProbe))
	}

	grandProbe, err := os.ReadFile(resPrefix + ".grand.txt")
	if err != nil {
		t.Fatalf("read grandchild probe result: %v", err)
	}
	if !strings.Contains(string(grandProbe), "permission_denied") || strings.Contains(string(grandProbe), "#token=") {
		t.Fatalf("expected descendant `mcp-guard ui` to be denied without token, got %q", string(grandProbe))
	}
}

func TestM0_ATK10_SSRFPostDNSAndInetAton(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	upstream := testutil.NewMockHTTPServer(testutil.MockHTTPOptions{})
	defer upstream.Close()

	cfgYAML := fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: false
security:
  default_action: deny
servers:
  blk_loopback:
    transport: streamable-http
    upstream_url: "http://127.0.0.1:19000/mcp"
    allow_private_upstream: false
  blk_metadata:
    transport: streamable-http
    upstream_url: "http://169.254.169.254/latest/meta-data"
    allow_private_upstream: false
  blk_v4mapped:
    transport: streamable-http
    upstream_url: "http://[::ffff:127.0.0.1]:8080/mcp"
    allow_private_upstream: false
  blk_v6loopback:
    transport: streamable-http
    upstream_url: "http://[::1]:8080/mcp"
    allow_private_upstream: false
  blk_decimal:
    transport: streamable-http
    upstream_url: "http://2130706433/mcp"
    allow_private_upstream: false
  blk_octal:
    transport: streamable-http
    upstream_url: "http://0177.0.0.1/mcp"
    allow_private_upstream: false
  blk_rfc1918:
    transport: streamable-http
    upstream_url: "http://10.0.0.5:8080/mcp"
    allow_private_upstream: false
  blk_localhost_dns:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: false
  allow_private_ctrl:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
`, strings.Replace(upstream.URL(), "127.0.0.1", "localhost", 1), upstream.URL())
	cfgPath := testutil.WriteYAMLConfig(t, cfgYAML)

	baseURL, stop := testutil.StartProxyCLI(t, binPath, cfgPath, t.TempDir(), "--standalone")
	defer stop()

	blockedServers := []string{
		"blk_loopback",
		"blk_metadata",
		"blk_v4mapped",
		"blk_v6loopback",
		"blk_decimal",
		"blk_octal",
		"blk_rfc1918",
		"blk_localhost_dns",
	}

	initPayload := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
	for _, srv := range blockedServers {
		resp, body := postJSON(t, baseURL+"/mcp/"+srv, nil, initPayload)
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("server %s expected HTTP 502, got %d body=%s", srv, resp.StatusCode, body)
		}
		var errEnv protocol.JSONRPCEnvelope
		if err := json.Unmarshal([]byte(body), &errEnv); err != nil {
			t.Fatalf("server %s invalid json response %q: %v", srv, body, err)
		}
		testutil.AssertJSONRPCErrorCode(t, errEnv, protocol.ErrSSRFBlocked)
	}

	// HTTP 302 redirect to private IP blocked with -32017.
	t.Run("http_302_redirect_to_private_ip_blocked", func(t *testing.T) {
		ssrfClient := proxy.NewSSRFHTTPClient(false, 2*time.Second)
		// Wrap transport with a local redirector while retaining NewSSRFHTTPClient's exact CheckRedirect & SSRF guard.
		wrappedClient := &http.Client{
			Timeout:       2 * time.Second,
			CheckRedirect: ssrfClient.CheckRedirect,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "public-upstream.example" {
					return &http.Response{
						StatusCode: http.StatusFound,
						Status:     "302 Found",
						Header: http.Header{
							"Location": []string{upstream.URL()},
						},
						Body:    io.NopCloser(strings.NewReader("")),
						Request: req,
					}, nil
				}
				return ssrfClient.Transport.RoundTrip(req)
			}),
		}

		redirCfg := &config.Config{
			Version: 1,
			Security: config.SecurityConfig{
				DefaultAction:    "deny",
				MaxFrameBytes:    config.DefaultMaxFrameBytes,
				MaxResponseBytes: config.DefaultMaxResponseBytes,
				MaxJSONDepth:     config.DefaultMaxJSONDepth,
			},
			Servers: map[string]config.ServerConfig{
				"redir_srv": {
					Transport:            "streamable-http",
					UpstreamURL:          "http://public-upstream.example/mcp",
					AllowPrivateUpstream: false,
				},
			},
		}
		h := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
			Config:     redirCfg,
			Standalone: true,
			HTTPClient: wrappedClient,
		})
		s := httptest.NewServer(h)
		defer s.Close()

		resp, body := postJSON(t, s.URL+"/mcp/redir_srv", nil, initPayload)
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("302 redirect to private IP expected 502, got %d body=%s", resp.StatusCode, body)
		}
		var errEnv protocol.JSONRPCEnvelope
		if err := json.Unmarshal([]byte(body), &errEnv); err != nil {
			t.Fatalf("invalid json response %q: %v", body, err)
		}
		testutil.AssertJSONRPCErrorCode(t, errEnv, protocol.ErrSSRFBlocked)

		// Also verify real MockHTTPServer /redirect endpoint triggers CheckRedirect SSRF block directly.
		upstream.SetRedirectTarget("http://169.254.169.254/latest/meta-data")
		reqToPrivate, _ := http.NewRequest(http.MethodPost, "http://169.254.169.254/latest/meta-data", nil)
		viaReq, _ := http.NewRequest(http.MethodPost, upstream.RedirectURL(), nil)
		if cerr := ssrfClient.CheckRedirect(reqToPrivate, []*http.Request{viaReq}); !proxy.IsSSRFError(cerr) {
			t.Fatalf("CheckRedirect expected IsSSRFError on private redirect target, got %v", cerr)
		}
	})

	// Control case: allow_private_upstream: true succeeds.
	respOK, bodyOK := postJSON(t, baseURL+"/mcp/allow_private_ctrl", nil, initPayload)
	if respOK.StatusCode != http.StatusOK || respOK.Header.Get("Mcp-Session-Id") == "" {
		t.Fatalf("allow_private_upstream: true expected 200 + Mcp-Session-Id, got %d body=%s", respOK.StatusCode, bodyOK)
	}
}

func TestM0_ATK12_OversizedFrameAndDeepJSON(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	rawOpts, _ := json.Marshal(testutil.MockStdioOptions{DefaultProtocolVersion: protocol.Version20250618})

	oversizedFrame := `{"jsonrpc":"2.0","id":99,"method":"ping","params":{"pad":"` + strings.Repeat("X", 5*1024*1024) + `"}}`
	deepJSON := fmt.Sprintf(`{"jsonrpc":"2.0","id":98,"method":"ping","params":%s}`, strings.Repeat(`{"a":`, 10000)+`1`+strings.Repeat(`}`, 10000))

	t.Run("stdio_wrap_oversized_5mib_and_10000_depth", func(t *testing.T) {
		ws := testutil.StartWrapCLI(t, binPath, []string{
			"--standalone",
			"--server-id", "atk12-stdio",
			"--",
			testExe,
		}, []string{
			testutil.EnvMockStdioHelper + "=server",
			testutil.EnvMockStdioOpts + "=" + string(rawOpts),
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

		// 5 MiB oversized frame -> -32002, zero panic
		ws.SendLine(t, oversizedFrame)
		_, envOver := ws.ReadEnvelope(t, 10*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envOver, protocol.ErrFrameLimitExceeded)

		// 10,000-level deep JSON -> -32002, zero panic
		ws.SendLine(t, deepJSON)
		_, envDeep := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envDeep, protocol.ErrFrameLimitExceeded)

		// Stream remains healthy afterward.
		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
		_, envPing := ws.ReadEnvelope(t, 5*time.Second)
		if len(envPing.Result) == 0 || len(envPing.Error) != 0 {
			t.Fatalf("expected ping after ATK-12 payloads to succeed, got %+v", envPing)
		}

		ws.CloseAndWait(t, 5*time.Second)
	})

	t.Run("http_proxy_oversized_5mib_and_10000_depth", func(t *testing.T) {
		upstream := testutil.NewMockHTTPServer(testutil.MockHTTPOptions{})
		defer upstream.Close()

		cfgYAML := fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: false
security:
  default_action: deny
servers:
  srv:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
`, upstream.URL())
		cfgPath := testutil.WriteYAMLConfig(t, cfgYAML)
		baseURL, stop := testutil.StartProxyCLI(t, binPath, cfgPath, t.TempDir(), "--standalone")
		defer stop()

		rInit, _ := postJSON(t, baseURL+"/mcp/srv", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		sid := rInit.Header.Get("Mcp-Session-Id")

		// 5 MiB oversized frame -> HTTP 413 + -32002
		rOver, bodyOver := postJSON(t, baseURL+"/mcp/srv", map[string]string{"Mcp-Session-Id": sid}, oversizedFrame)
		if rOver.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("5 MiB HTTP body expected 413, got %d body=%s", rOver.StatusCode, bodyOver)
		}
		var envOver protocol.JSONRPCEnvelope
		if err := json.Unmarshal([]byte(bodyOver), &envOver); err != nil {
			t.Fatalf("invalid json response %q: %v", bodyOver, err)
		}
		testutil.AssertJSONRPCErrorCode(t, envOver, protocol.ErrFrameLimitExceeded)

		// 10,000-level deep JSON -> HTTP 400 + -32002
		rDeep, bodyDeep := postJSON(t, baseURL+"/mcp/srv", map[string]string{"Mcp-Session-Id": sid}, deepJSON)
		if rDeep.StatusCode != http.StatusBadRequest {
			t.Fatalf("10,000-level deep JSON expected 400, got %d body=%s", rDeep.StatusCode, bodyDeep)
		}
		var envDeep protocol.JSONRPCEnvelope
		if err := json.Unmarshal([]byte(bodyDeep), &envDeep); err != nil {
			t.Fatalf("invalid json response %q: %v", bodyDeep, err)
		}
		testutil.AssertJSONRPCErrorCode(t, envDeep, protocol.ErrFrameLimitExceeded)
	})
}

func TestM0_ConcurrentWrapSingletonDaemonAndKillBroadcast(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	const nWraps = 6
	stateDir := t.TempDir()

	// Ensure detached daemon process is terminated before t.TempDir() cleanup on Windows.
	var daemonPIDMu sync.Mutex
	var trackedDaemonPID int
	t.Cleanup(func() {
		daemonPIDMu.Lock()
		pid := trackedDaemonPID
		daemonPIDMu.Unlock()
		if pid == 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			c, derr := ipc.Dial(ctx, stateDir)
			if derr == nil {
				if resp, perr := c.Ping(ctx); perr == nil {
					pid = resp.DaemonPID
				}
				_ = c.Close()
			}
			cancel()
		}
		testutil.KillProcessAndWaitIPCDown(pid, stateDir, 2*time.Second)
	})

	// TCP observer receives one connection per child and one per grandchild (12 total).
	obsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen TCP observer: %v", err)
	}
	defer func() { _ = obsLn.Close() }()

	const expectedConns = nWraps * 2
	connCh := make(chan net.Conn, expectedConns)
	go func() {
		for {
			c, aerr := obsLn.Accept()
			if aerr != nil {
				return
			}
			connCh <- c
		}
	}()

	mockOpts := testutil.MockStdioOptions{
		DefaultProtocolVersion: protocol.Version20250618,
		SpawnGrandchild:        true,
		TCPNotifyAddr:          obsLn.Addr().String(),
		GrandchildHold:         30 * time.Second,
	}
	rawOpts, _ := json.Marshal(mockOpts)

	var cfgBuilder strings.Builder
	cfgBuilder.WriteString("version: 1\nsecurity:\n  default_action: deny\n  namespace_prefix: false\nservers:\n")
	for i := 0; i < nWraps; i++ {
		fmt.Fprintf(&cfgBuilder, "  race-srv-%d:\n    transport: stdio\n    trust_on_first_use: true\n    allow_tools:\n      - name: echo_lossless\n", i)
	}
	raceCfgPath := testutil.WriteYAMLConfig(t, cfgBuilder.String())

	// Launch N concurrent `mcp-guard wrap` processes racing on control.lock to auto-launch daemon.
	sessions := make([]*testutil.WrapSession, nWraps)
	var startWG sync.WaitGroup
	startGate := make(chan struct{})

	raceStart := time.Now()
	for i := 0; i < nWraps; i++ {
		startWG.Add(1)
		go func(idx int) {
			defer startWG.Done()
			<-startGate
			ws := testutil.StartWrapCLI(t, binPath, []string{
				"--strict-daemon",
				"--config", raceCfgPath,
				"--state-dir", stateDir,
				"--server-id", fmt.Sprintf("race-srv-%d", idx),
				"--session-key", fmt.Sprintf("race-sess-%d", idx),
				"--",
				testExe,
			}, []string{
				testutil.EnvMockStdioHelper + "=server",
				testutil.EnvMockStdioOpts + "=" + string(rawOpts),
			})
			ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
			_, envInit := ws.ReadEnvelope(t, 5*time.Second)
			if len(envInit.Result) == 0 || len(envInit.Error) != 0 {
				t.Errorf("wrap %d initialize failed: %+v", idx, envInit)
			}
			ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
			ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
			_, envList := ws.ReadEnvelope(t, 5*time.Second)
			if len(envList.Result) == 0 || len(envList.Error) != 0 {
				t.Errorf("wrap %d tools/list failed: %+v", idx, envList)
			}
			ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_lossless"}}`)
			_, envCall := ws.ReadEnvelope(t, 5*time.Second)
			if len(envCall.Result) == 0 || len(envCall.Error) != 0 {
				t.Errorf("wrap %d tools/call failed: %+v", idx, envCall)
			}
			sessions[idx] = ws
		}(i)
	}
	close(startGate)
	startWG.Wait()
	raceElapsed := time.Since(raceStart)
	if raceElapsed > 5*time.Second {
		t.Fatalf("concurrent wrap startup took too long: %s", raceElapsed)
	}

	// Verify only 1 unique Daemon PID was launched.
	pingCtx, pingCancel := context.WithTimeout(context.Background(), 2*time.Second)
	ipcClient, err := ipc.Dial(pingCtx, stateDir)
	if err != nil {
		pingCancel()
		t.Fatalf("Dial singleton daemon: %v", err)
	}
	pingResp, err := ipcClient.Ping(pingCtx)
	_ = ipcClient.Close()
	pingCancel()
	if err != nil || pingResp.DaemonPID <= 0 {
		t.Fatalf("Ping singleton daemon failed: resp=%+v err=%v", pingResp, err)
	}
	daemonPIDMu.Lock()
	trackedDaemonPID = pingResp.DaemonPID
	daemonPIDMu.Unlock()

	logBytes, err := os.ReadFile(filepath.Join(stateDir, "daemon.log"))
	if err != nil {
		t.Fatalf("read daemon.log: %v", err)
	}
	daemonStarts := strings.Count(string(logBytes), "mcp-guard daemon listening")
	if daemonStarts != 1 {
		t.Fatalf("expected exactly 1 singleton daemon start in daemon.log, got %d:\n%s", daemonStarts, string(logBytes))
	}

	// Wait for all 6 child + 6 grandchild TCP connections so we know all 12 processes are alive.
	obsConns := make([]net.Conn, 0, expectedConns)
	for i := 0; i < expectedConns; i++ {
		select {
		case c := <-connCh:
			obsConns = append(obsConns, c)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for child/grandchild TCP connections (%d/%d)", i, expectedConns)
		}
	}
	defer func() {
		for _, c := range obsConns {
			_ = c.Close()
		}
	}()

	deadCh := make(chan struct{}, expectedConns)
	for _, c := range obsConns {
		go func(conn net.Conn) {
			var b [64]byte
			for {
				if _, rerr := conn.Read(b[:]); rerr != nil {
					deadCh <- struct{}{}
					return
				}
			}
		}(c)
	}

	// Retrieve UI launch token from unrelated caller (`mcp-guard ui`) and trigger POST /api/v1/kill.
	uiCmd := exec.Command(binPath, "ui", "--state-dir", stateDir)
	testutil.ConfigureNoWindowCmd(uiCmd)
	var uiOut, uiErr bytes.Buffer
	uiCmd.Stdout = &uiOut
	uiCmd.Stderr = &uiErr
	if err := uiCmd.Run(); err != nil {
		t.Fatalf("mcp-guard ui failed: %v (%s)", err, uiErr.String())
	}
	baseURL, token := testutil.ExtractTokenFromLaunchURL(t, strings.TrimSpace(uiOut.String()))

	killReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/kill", strings.NewReader("{}"))
	killReq.Header.Set("Authorization", "Bearer "+token)
	killReq.Header.Set("Content-Type", "application/json")

	killStart := time.Now()
	killResp, err := http.DefaultClient.Do(killReq)
	if err != nil {
		t.Fatalf("POST /api/v1/kill: %v", err)
	}
	killBody, _ := io.ReadAll(killResp.Body)
	_ = killResp.Body.Close()
	if killResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/kill status=%d body=%s", killResp.StatusCode, string(killBody))
	}

	var killSummary struct {
		Status          string `json:"status"`
		TerminatedTrees int    `json:"terminated_trees"`
	}
	if err := json.Unmarshal(killBody, &killSummary); err != nil || killSummary.TerminatedTrees != nWraps {
		t.Fatalf("expected terminated_trees=%d, got %s (err=%v)", nWraps, string(killBody), err)
	}

	for i := 0; i < expectedConns; i++ {
		select {
		case <-deadCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for process %d/%d to terminate after kill", i+1, expectedConns)
		}
	}
	killElapsed := time.Since(killStart)
	t.Logf("terminated %d child+grandchild trees (%d processes) in %s", nWraps, expectedConns, killElapsed)
	if killElapsed > 250*time.Millisecond {
		t.Fatalf("kill tree termination took %s (excessive latency)", killElapsed)
	}

	// Subsequent requests on all N wrap sessions MUST return -32014 (ERR_KILL_SWITCH_ACTIVE).
	for i, ws := range sessions {
		ws.SendLine(t, `{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"echo_lossless"}}`)
		_, envKill := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envKill, protocol.ErrKillSwitchActive)
		_ = i
	}

	for _, ws := range sessions {
		ws.CloseAndWait(t, 5*time.Second)
	}
}

func TestM0_CLIKillSubcommandTiming(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	stateDir := t.TempDir()
	_, _, stopDaemon := testutil.StartDaemonCLI(t, binPath, "", stateDir)
	defer stopDaemon()

	obsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = obsLn.Close() }()

	connCh := make(chan net.Conn, 2)
	go func() {
		for i := 0; i < 2; i++ {
			c, aerr := obsLn.Accept()
			if aerr != nil {
				return
			}
			connCh <- c
		}
	}()

	rawOpts, _ := json.Marshal(testutil.MockStdioOptions{
		DefaultProtocolVersion: protocol.Version20250618,
		SpawnGrandchild:        true,
		TCPNotifyAddr:          obsLn.Addr().String(),
		GrandchildHold:         30 * time.Second,
	})

	ws := testutil.StartWrapCLI(t, binPath, []string{
		"--strict-daemon",
		"--state-dir", stateDir,
		"--server-id", "cli-kill-srv",
		"--",
		testExe,
	}, []string{
		testutil.EnvMockStdioHelper + "=server",
		testutil.EnvMockStdioOpts + "=" + string(rawOpts),
	})

	ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)

	c1 := <-connCh
	c2 := <-connCh
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()

	dead1 := make(chan struct{})
	dead2 := make(chan struct{})
	go func() {
		var b [64]byte
		for {
			if _, e := c1.Read(b[:]); e != nil {
				close(dead1)
				return
			}
		}
	}()
	go func() {
		var b [64]byte
		for {
			if _, e := c2.Read(b[:]); e != nil {
				close(dead2)
				return
			}
		}
	}()

	killStart := time.Now()
	killCmd := exec.Command(binPath, "kill", "--state-dir", stateDir)
	testutil.ConfigureNoWindowCmd(killCmd)
	var kOut, kErr bytes.Buffer
	killCmd.Stdout = &kOut
	killCmd.Stderr = &kErr
	if err := killCmd.Run(); err != nil {
		t.Fatalf("mcp-guard kill failed: %v (%s)", err, kErr.String())
	}

	<-dead1
	<-dead2
	killElapsed := time.Since(killStart)
	t.Logf("`mcp-guard kill` terminated child+grandchild tree in %s", killElapsed)

	var kRes struct {
		Status          string `json:"status"`
		Killed          bool   `json:"killed"`
		TerminatedTrees int    `json:"terminated_trees"`
	}
	if err := json.Unmarshal(kOut.Bytes(), &kRes); err != nil || !kRes.Killed || kRes.TerminatedTrees != 1 {
		t.Fatalf("unexpected kill output %q (err=%v)", kOut.String(), err)
	}

	ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	_, envAfter := ws.ReadEnvelope(t, 5*time.Second)
	testutil.AssertJSONRPCErrorCode(t, envAfter, protocol.ErrKillSwitchActive)
	ws.CloseAndWait(t, 5*time.Second)
}

func postJSON(t testing.TB, targetURL string, headers map[string]string, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, targetURL, strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", targetURL, err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(b)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
