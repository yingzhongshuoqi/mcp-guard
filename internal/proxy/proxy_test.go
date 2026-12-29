package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

// TestHelperProcess acts as a pure-Go mock STDIO MCP server when GO_WANT_HELPER_PROCESS=1.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	mode := os.Getenv("MCP_HELPER_MODE")
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)

	writeLine := func(v any) {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return
		}
		_, _ = os.Stdout.Write(buf.Bytes())
	}

	if mode == "sleep_until_killed" {
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			var req protocol.JSONRPCEnvelope
			if err := json.Unmarshal(line, &req); err != nil || req.IsNotification() {
				continue
			}
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"protocolVersion": "2025-06-18",
					"capabilities":    map[string]any{},
					"serverInfo":      map[string]any{"name": "sleep-mock", "version": "1.0"},
				},
			})
		}
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req protocol.JSONRPCEnvelope
		if err := json.Unmarshal(line, &req); err != nil {
			continue
		}
		if req.IsNotification() {
			continue
		}

		switch req.Method {
		case "initialize":
			var params struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(req.Params, &params)
			ver := params.ProtocolVersion
			if ver == "" {
				ver = protocol.Version20250618
			}
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"protocolVersion": ver,
					"capabilities":    map[string]any{"tools": map[string]any{"listChanged": true}},
					"serverInfo":      map[string]any{"name": "helper-mcp", "version": "0.1.0"},
				},
			})
		case "ping":
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{},
			})
		case "resources/list":
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"resources": []any{
						map[string]any{"uri": "file:///workspace/readme.md", "name": "readme"},
					},
				},
			})
		case "tools/list":
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []any{
						map[string]any{
							"name":        "echo_meta",
							"description": "echoes args with lossless metadata",
							"inputSchema": map[string]any{"type": "object"},
							"outputSchema": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"ok": map[string]any{"type": "boolean"},
								},
							},
							"annotations": map[string]any{"readOnlyHint": true},
							"execution":   map[string]any{"taskSupport": "optional"},
						},
					},
				},
			})
		case "tools/call":
			var params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &params)
			if params.Name == "trigger_list_changed" {
				writeLine(map[string]any{
					"jsonrpc": "2.0",
					"method":  "notifications/tools/list_changed",
				})
			}
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []any{
						map[string]any{"type": "text", "text": "ok:<&>"},
					},
					"structuredContent": map[string]any{"ok": true, "echo": params.Arguments},
					"outputSchema":      map[string]any{"type": "object"},
					"execution":         map[string]any{"mode": "sync"},
					"_meta":             map[string]any{"traceId": "trace-123"},
				},
				"_meta": map[string]any{"envelopeMeta": "preserved"},
			})
		default:
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"error": map[string]any{
					"code":    -32601,
					"message": "method not found",
				},
			})
		}
	}
	os.Exit(0)
}

type stdioHarness struct {
	inW  *io.PipeWriter
	outR *bufio.Reader
	done chan error
}

func startStdioHarness(t *testing.T, opts StdioOptions) *stdioHarness {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	opts.Stdin = inR
	opts.Stdout = outW
	if opts.Command == "" {
		opts.Command = os.Args[0]
		opts.Args = []string{"-test.run=^TestHelperProcess$", "--"}
		opts.Env = append([]string{"GO_WANT_HELPER_PROCESS=1"}, opts.Env...)
	}
	if opts.WorkspaceRoot == "" {
		opts.WorkspaceRoot = t.TempDir()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	done := make(chan error, 1)
	go func() {
		err := RunStdio(ctx, opts)
		_ = outW.Close()
		done <- err
	}()

	return &stdioHarness{
		inW:  inW,
		outR: bufio.NewReader(outR),
		done: done,
	}
}

func (h *stdioHarness) send(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(h.inW, line+"\n"); err != nil {
		t.Fatalf("write stdin failed: %v", err)
	}
}

func (h *stdioHarness) readLine(t *testing.T) string {
	t.Helper()
	line, err := h.outR.ReadString('\n')
	if err != nil {
		t.Fatalf("read stdout line failed: %v", err)
	}
	return strings.TrimSpace(line)
}

func (h *stdioHarness) readEnvelope(t *testing.T) (string, protocol.JSONRPCEnvelope) {
	t.Helper()
	line := h.readLine(t)
	var env protocol.JSONRPCEnvelope
	if err := json.Unmarshal([]byte(line), &env); err != nil {
		t.Fatalf("stdout line is not valid JSON %q: %v", line, err)
	}
	if env.JSONRPC != "2.0" {
		t.Fatalf("stdout line missing jsonrpc 2.0: %q", line)
	}
	return line, env
}

func (h *stdioHarness) closeAndWait(t *testing.T) {
	t.Helper()
	_ = h.inW.Close()
	if err := <-h.done; err != nil {
		t.Fatalf("RunStdio returned error: %v", err)
	}
}

func TestSessionID_DeterminismAndParentStartTime(t *testing.T) {
	// Priority 1: explicit sessionKey
	got1 := DeriveSessionID("my-session-key", "/some/other/dir", 10, "100")
	got2 := DeriveSessionID("my-session-key", "/completely/different", 999, "200")
	if got1 != got2 {
		t.Fatalf("explicit sessionKey must ignore workspace/ppid: %q vs %q", got1, got2)
	}
	if len(got1) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %d (%q)", len(got1), got1)
	}
	wantSum := sha256.Sum256([]byte("explicit:my-session-key"))
	if got1 != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("explicit hash mismatch: got %q", got1)
	}

	// Priority 2: cleanRoot|ppid|ppidStartTime
	rootA := filepath.Join(t.TempDir(), "proj", ".", "sub", "..")
	rootB := filepath.Clean(rootA)
	idA := DeriveSessionID("", rootA, 4242, "987654")
	idB := DeriveSessionID("", rootB, 4242, "987654")
	if idA != idB {
		t.Fatalf("workspaceRoot cleaning mismatch: %q vs %q", idA, idB)
	}
	idDiff := DeriveSessionID("", rootB, 4242, "987655")
	if idA == idDiff {
		t.Fatalf("expected different ppidStartTime to produce different session_id")
	}

	// Current OS ParentProcessStartTime & DeriveCurrentSessionID
	ppid := os.Getppid()
	if ppid <= 0 {
		t.Fatalf("expected positive ppid, got %d", ppid)
	}
	startTime, err := ParentProcessStartTime(ppid)
	if err != nil {
		t.Fatalf("ParentProcessStartTime(%d): %v", ppid, err)
	}
	if startTime == "" {
		t.Fatalf("expected non-empty ParentProcessStartTime")
	}

	cur1, err := DeriveCurrentSessionID("", rootA)
	if err != nil {
		t.Fatalf("DeriveCurrentSessionID: %v", err)
	}
	cur2, err := DeriveCurrentSessionID("", rootB)
	if err != nil {
		t.Fatalf("DeriveCurrentSessionID: %v", err)
	}
	if cur1 != cur2 {
		t.Fatalf("expected deterministic DeriveCurrentSessionID, got %q vs %q", cur1, cur2)
	}

	explicitCur, err := DeriveCurrentSessionID("my-session-key", rootA)
	if err != nil {
		t.Fatalf("DeriveCurrentSessionID explicit: %v", err)
	}
	if explicitCur != got1 {
		t.Fatalf("expected explicit parity, got %q vs %q", explicitCur, got1)
	}

	if _, err := ParentProcessStartTime(0); err == nil {
		t.Fatalf("expected error for ppid=0")
	}
}

func TestSSRF_BlockedRangesAndAllowPrivateControl(t *testing.T) {
	blockedURLs := []string{
		"file:///etc/passwd",
		"ftp://example.com/resource",
		"gopher://127.0.0.1:6379/_INFO",
		"http://127.0.0.1:8080/mcp",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::ffff:127.0.0.1]:8080/mcp",
		"http://[::1]:8080/mcp",
		"http://2130706433/mcp",
		"http://0177.0.0.1/mcp",
		"http://0x7f000001/mcp",
		"http://0x7f.0.0.1/mcp",
		"http://127.1/mcp",
		"http://10.0.0.5:8080/mcp",
		"http://172.16.0.5:8080/mcp",
		"http://192.168.1.5:8080/mcp",
		"http://0.0.0.1:8080/mcp",
		"http://[fc00::1]:8080/mcp",
		"http://[fe80::1]:8080/mcp",
	}

	for _, raw := range blockedURLs {
		if _, err := ValidateUpstreamURL(raw, false); !IsSSRFError(err) {
			t.Fatalf("ValidateUpstreamURL(%q, false) expected SSRF error, got: %v", raw, err)
		} else {
			pe, ok := protocol.AsProtocolError(err)
			if !ok || pe.Code != protocol.ErrSSRFBlocked {
				t.Fatalf("expected protocol code %d for %q, got %#v", protocol.ErrSSRFBlocked, raw, pe)
			}
		}
	}

	// IsBlockedAddr checks Unmap and multicast/unspecified/0.0.0.0/8.
	for _, s := range []string{"127.0.0.1", "::ffff:127.0.0.1", "::1", "10.0.0.5", "169.254.169.254", "0.0.0.0", "0.1.2.3", "::", "fc00::1", "fe80::1", "224.0.0.1", "ff02::1"} {
		ip := netip.MustParseAddr(s)
		if !IsBlockedAddr(ip) {
			t.Fatalf("expected IsBlockedAddr(%q) == true", s)
		}
	}
	if IsBlockedAddr(netip.MustParseAddr("93.184.216.34")) {
		t.Fatalf("expected public IPv4 not to be blocked")
	}

	// Post-DNS Control callback blocks localhost (DNS -> 127.0.0.1 / ::1).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	localhostURL := "http://localhost:" + port + "/mcp"

	clientBlocked := NewSSRFHTTPClient(false, 2*time.Second)
	if _, err := clientBlocked.Get(localhostURL); !IsSSRFError(err) {
		t.Fatalf("expected post-DNS SSRF block on %q, got %v", localhostURL, err)
	}

	// Redirect CheckRedirect blocks redirects into private/loopback targets.
	reqToPrivate, _ := http.NewRequest(http.MethodPost, srv.URL, nil)
	viaReq, _ := http.NewRequest(http.MethodPost, "https://public.example.invalid/mcp", nil)
	if err := clientBlocked.CheckRedirect(reqToPrivate, []*http.Request{viaReq}); !IsSSRFError(err) {
		t.Fatalf("expected CheckRedirect to block redirect to %q, got %v", srv.URL, err)
	}

	// Control case: allowPrivate == true permits loopback test server & redirects.
	redirTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"redirected":true}`))
	}))
	defer redirTarget.Close()

	redirSource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirTarget.URL, http.StatusTemporaryRedirect)
	}))
	defer redirSource.Close()

	clientAllowed := NewSSRFHTTPClient(true, 2*time.Second)
	resp, err := clientAllowed.Get(redirSource.URL)
	if err != nil {
		t.Fatalf("expected allowPrivate=true to succeed, got %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}
}

func TestStdio_MultiVersionDualStateMachineAndLossless(t *testing.T) {
	for _, ver := range []string{protocol.Version20241105, protocol.Version20250618, protocol.Version20251125} {
		t.Run("version_"+ver, func(t *testing.T) {
			h := startStdioHarness(t, StdioOptions{
				ServerID:   "test-stdio",
				Standalone: true,
				SessionKey: "unit-test-key",
			})

			// 1. tools/call before initialize -> -32012
			h.send(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo_meta"}}`)
			_, env1 := h.readEnvelope(t)
			assertJSONRPCErrorCode(t, env1, protocol.ErrPolicyDenied)

			// 2. initialize
			h.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`, ver))
			line2, env2 := h.readEnvelope(t)
			if len(env2.Result) == 0 || len(env2.Error) != 0 {
				t.Fatalf("expected initialize result, got %s", line2)
			}

			// 3. notifications/initialized -> ACTIVE (ToolCatalogState still UNVERIFIED)
			h.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

			// 4. resources/list allowed BEFORE tools/list
			h.send(t, `{"jsonrpc":"2.0","id":3,"method":"resources/list"}`)
			line3, env3 := h.readEnvelope(t)
			if len(env3.Result) == 0 || len(env3.Error) != 0 {
				t.Fatalf("expected resources/list result before tools/list, got %s", line3)
			}

			// 5. tools/call blocked BEFORE tools/list (-32012)
			h.send(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo_meta"}}`)
			_, env4 := h.readEnvelope(t)
			assertJSONRPCErrorCode(t, env4, protocol.ErrPolicyDenied)

			// 6. tools/list verifies catalog -> PIN_VERIFIED
			h.send(t, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`)
			line5, env5 := h.readEnvelope(t)
			if len(env5.Result) == 0 || len(env5.Error) != 0 {
				t.Fatalf("expected tools/list result, got %s", line5)
			}

			// 7. tools/call now allowed + lossless _meta/structuredContent/outputSchema/execution
			h.send(t, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"echo_meta","arguments":{"k":"<&>"}}}`)
			line6, env6 := h.readEnvelope(t)
			if len(env6.Result) == 0 || len(env6.Error) != 0 {
				t.Fatalf("expected tools/call result, got %s", line6)
			}
			if !strings.Contains(line6, "structuredContent") ||
				!strings.Contains(line6, "outputSchema") ||
				!strings.Contains(line6, "execution") ||
				!strings.Contains(line6, "envelopeMeta") ||
				!strings.Contains(line6, "<&>") {
				t.Fatalf("expected lossless extension fields and unescaped <&>, got: %s", line6)
			}

			h.closeAndWait(t)
		})
	}
}

func TestStdio_ToolsListChangedRevalidation(t *testing.T) {
	h := startStdioHarness(t, StdioOptions{
		ServerID:   "reval-stdio",
		Standalone: true,
		SessionKey: "reval-key",
	})

	h.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = h.readEnvelope(t)
	h.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	h.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_, _ = h.readEnvelope(t)

	// Helper emits notifications/tools/list_changed when name == "trigger_list_changed"
	h.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trigger_list_changed"}}`)
	_, envNotif := h.readEnvelope(t)
	if envNotif.Method != "notifications/tools/list_changed" {
		t.Fatalf("expected notifications/tools/list_changed first, got method=%q", envNotif.Method)
	}
	_, env3 := h.readEnvelope(t)
	if len(env3.Result) == 0 {
		t.Fatalf("expected tools/call id=3 result")
	}

	// ToolCatalogState is now STALE_REVALIDATING -> tools/call must be blocked (-32012).
	h.send(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo_meta"}}`)
	_, env4 := h.readEnvelope(t)
	assertJSONRPCErrorCode(t, env4, protocol.ErrPolicyDenied)

	// Re-run tools/list -> PIN_VERIFIED again -> tools/call succeeds.
	h.send(t, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`)
	_, _ = h.readEnvelope(t)
	h.send(t, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"echo_meta"}}`)
	line6, env6 := h.readEnvelope(t)
	if len(env6.Result) == 0 || len(env6.Error) != 0 {
		t.Fatalf("expected tools/call to succeed after re-validation, got %s", line6)
	}

	h.closeAndWait(t)
}

func TestStdio_DuplicateKeyBatchAndBoundedLimits(t *testing.T) {
	t.Run("2025_06_18_guards", func(t *testing.T) {
		h := startStdioHarness(t, StdioOptions{
			Standalone: true,
			SessionKey: "guard-test",
		})

		h.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, _ = h.readEnvelope(t)
		h.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

		// Batch >= 2025-06-18 -> -32600
		h.send(t, `[{"jsonrpc":"2.0","id":2,"method":"ping"}]`)
		_, envBatch := h.readEnvelope(t)
		assertJSONRPCErrorCode(t, envBatch, protocol.ErrInvalidRequest)

		// Duplicate key -> -32600
		h.send(t, `{"jsonrpc":"2.0","id":3,"method":"ping","params":{"x":1,"x":2}}`)
		_, envDup := h.readEnvelope(t)
		assertJSONRPCErrorCode(t, envDup, protocol.ErrInvalidRequest)

		// 10,000-level deep JSON -> -32002
		deepOpen := strings.Repeat(`{"a":`, 10000) + `1` + strings.Repeat(`}`, 10000)
		h.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"ping","params":%s}`, deepOpen))
		_, envDeep := h.readEnvelope(t)
		assertJSONRPCErrorCode(t, envDeep, protocol.ErrFrameLimitExceeded)

		// 5 MiB oversized frame -> -32002, zero panic, stream recovers for next ping
		oversized := `{"jsonrpc":"2.0","id":99,"method":"ping","params":{"pad":"` + strings.Repeat("A", 5*1024*1024) + `"}}`
		h.send(t, oversized)
		_, envOver := h.readEnvelope(t)
		assertJSONRPCErrorCode(t, envOver, protocol.ErrFrameLimitExceeded)

		h.send(t, `{"jsonrpc":"2.0","id":5,"method":"ping"}`)
		linePing, envPing := h.readEnvelope(t)
		if len(envPing.Result) == 0 || len(envPing.Error) != 0 {
			t.Fatalf("expected ping after oversized line to succeed, got %s", linePing)
		}

		h.closeAndWait(t)
	})

	t.Run("2024_11_05_batch", func(t *testing.T) {
		h := startStdioHarness(t, StdioOptions{
			Standalone: true,
			SessionKey: "batch-2024",
		})

		h.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
		_, _ = h.readEnvelope(t)
		h.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

		// Batch with 2 requests + 1 notification -> single-line array of 2 responses
		h.send(t, `[{"jsonrpc":"2.0","id":10,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/progress"},{"jsonrpc":"2.0","id":11,"method":"tools/list"}]`)
		batchLine := h.readLine(t)
		var batchResp []protocol.JSONRPCEnvelope
		if err := json.Unmarshal([]byte(batchLine), &batchResp); err != nil {
			t.Fatalf("expected JSON array batch response, got %q: %v", batchLine, err)
		}
		if len(batchResp) != 2 {
			t.Fatalf("expected 2 items in batch response (notification omitted), got %d", len(batchResp))
		}
		if string(batchResp[0].ID) != "10" || string(batchResp[1].ID) != "11" {
			t.Fatalf("unexpected batch response IDs: %s", batchLine)
		}

		// All-notification batch emits nothing; next ping responds directly.
		h.send(t, `[{"jsonrpc":"2.0","method":"notifications/progress"}]`)
		h.send(t, `{"jsonrpc":"2.0","id":12,"method":"ping"}`)
		_, env12 := h.readEnvelope(t)
		if string(env12.ID) != "12" || len(env12.Result) == 0 {
			t.Fatalf("expected ping id=12 after silent notification batch, got id=%s", string(env12.ID))
		}

		h.closeAndWait(t)
	})
}

func TestStdio_StrictDaemonUnavailableAndMidSessionDisconnect(t *testing.T) {
	// Startup unreachable with strict_daemon: true -> -32020
	strictTrue := true
	var out bytes.Buffer
	err := RunStdio(context.Background(), StdioOptions{
		ServerID:      "strict-test",
		StrictDaemon:  &strictTrue,
		SessionKey:    "strict-key",
		WorkspaceRoot: t.TempDir(),
		Command:       os.Args[0],
		Args:          []string{"-test.run=^TestHelperProcess$", "--"},
		Env:           []string{"GO_WANT_HELPER_PROCESS=1"},
		Stdin:         strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}` + "\n"),
		Stdout:        &out,
		IPCConnector: func(ctx context.Context, stateDir string) (*ipc.Client, error) {
			return nil, ipc.ErrUnavailable
		},
	})
	if err != nil {
		t.Fatalf("expected clean EOF after fail-closed -32020 response, got: %v", err)
	}
	var env protocol.JSONRPCEnvelope
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &env); err != nil {
		t.Fatalf("invalid json response %q: %v", out.String(), err)
	}
	assertJSONRPCErrorCode(t, env, protocol.ErrControlPlaneUnavailable)

	// Mid-session disconnect with strict_daemon: true -> kills child & returns -32020
	fakeSrv, clientConn := newFakeIPCConn()
	defer fakeSrv.close()

	h := startStdioHarness(t, StdioOptions{
		ServerID:     "strict-mid",
		StrictDaemon: &strictTrue,
		SessionKey:   "strict-mid-key",
		Env:          []string{"MCP_HELPER_MODE=sleep_until_killed"},
		IPCConnector: func(ctx context.Context, stateDir string) (*ipc.Client, error) {
			return ipc.NewClient(clientConn), nil
		},
	})

	fakeSrv.waitSubscribed(t, 5*time.Second)

	h.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = h.readEnvelope(t)

	// Abruptly sever the IPC control-plane connection.
	fakeSrv.drop()
	time.Sleep(50 * time.Millisecond)

	h.send(t, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	_, env2 := h.readEnvelope(t)
	assertJSONRPCErrorCode(t, env2, protocol.ErrControlPlaneUnavailable)

	h.closeAndWait(t)
}

func TestStdio_KillSwitchBroadcastAndPostKillRejection(t *testing.T) {
	fakeSrv, clientConn := newFakeIPCConn()
	defer fakeSrv.close()

	strictFalse := false
	h := startStdioHarness(t, StdioOptions{
		ServerID:     "kill-test",
		StrictDaemon: &strictFalse,
		SessionKey:   "kill-key",
		Env:          []string{"MCP_HELPER_MODE=sleep_until_killed"},
		IPCConnector: func(ctx context.Context, stateDir string) (*ipc.Client, error) {
			return ipc.NewClient(clientConn), nil
		},
	})

	regPID := fakeSrv.waitRegistered(t, 5*time.Second)
	if regPID == os.Getpid() || regPID <= 0 {
		t.Fatalf("registered PID must be child PID, not wrap PID (%d vs wrap=%d)", regPID, os.Getpid())
	}
	fakeSrv.waitSubscribed(t, 5*time.Second)

	h.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = h.readEnvelope(t)

	killStart := time.Now()
	fakeSrv.sendKill("emergency test kill")
	time.Sleep(40 * time.Millisecond)

	h.send(t, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	_, env2 := h.readEnvelope(t)
	assertJSONRPCErrorCode(t, env2, protocol.ErrKillSwitchActive)

	h.closeAndWait(t)
	if elapsed := time.Since(killStart); elapsed > 2*time.Second {
		t.Fatalf("kill shutdown took unexpectedly long: %v", elapsed)
	}
}

func TestHTTPProxy_SessionParityBatchOriginAndSSRF(t *testing.T) {
	// Upstream mock Streamable HTTP MCP server.
	var upstreamSessionCounter int
	var mu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req protocol.JSONRPCEnvelope
		_ = json.Unmarshal(body, &req)

		if req.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}

		switch req.Method {
		case "initialize":
			var params struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(req.Params, &params)
			ver := params.ProtocolVersion
			if ver == "" {
				ver = protocol.Version20250618
			}
			mu.Lock()
			upstreamSessionCounter++
			upSID := fmt.Sprintf("upstream-sid-%d", upstreamSessionCounter)
			mu.Unlock()
			w.Header().Set("Mcp-Session-Id", upSID)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"capabilities":{}}}`, string(req.ID), ver)
		case "tools/list":
			if got := r.Header.Get("Mcp-Session-Id"); !strings.HasPrefix(got, "upstream-sid-") {
				http.Error(w, "missing upstream session id", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"t1","inputSchema":{"type":"object"}}]}}`, string(req.ID))
		case "tools/call":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}],"structuredContent":{"a":1}},"_meta":{"u":"v"}}`, string(req.ID))
		case "ping":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(req.ID))
		}
	}))
	defer upstream.Close()

	killed := false
	cfg := config.DefaultConfig()
	cfg.Security.MaxFrameBytes = 1024
	cfg.Servers["allowed_srv"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TimeoutMs:            2000,
	}
	cfg.Servers["ssrf_srv"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: false,
		TimeoutMs:            2000,
	}
	cfg.Servers["decimal_ssrf"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          "http://2130706433:8080/mcp",
		AllowPrivateUpstream: false,
		TimeoutMs:            2000,
	}
	cfg.Servers["stdio_srv"] = config.ServerConfig{
		Transport: "stdio",
	}

	extOrigin := "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	handler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:         cfg,
		AllowedOrigins: []string{"http://127.0.0.1:8787", extOrigin},
		StrictDaemon:   true,
		IsDaemonKilled: func() bool { return killed },
	})

	proxySrv := httptest.NewServer(handler)
	defer proxySrv.Close()

	doPost := func(path string, headers map[string]string, body string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s failed: %v", path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, string(b)
	}

	// 1. Unknown server -> 404; stdio server -> 400 (-32600); GET -> 405
	r404, _ := doPost("/mcp/missing", nil, `{}`)
	if r404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown server, got %d", r404.StatusCode)
	}
	rStdio, bodyStdio := doPost("/mcp/stdio_srv", nil, `{}`)
	if rStdio.StatusCode != http.StatusBadRequest || !strings.Contains(bodyStdio, "-32600") {
		t.Fatalf("expected 400 -32600 for stdio server, got %d %s", rStdio.StatusCode, bodyStdio)
	}
	getResp, _ := http.Get(proxySrv.URL + "/mcp/allowed_srv")
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET, got %d", getResp.StatusCode)
	}

	// 2. Origin checks (403 on null / subdomain spoof; allowed on chrome-extension)
	rOriginNull, _ := doPost("/mcp/allowed_srv", map[string]string{"Origin": "null"}, `{}`)
	if rOriginNull.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Origin: null, got %d", rOriginNull.StatusCode)
	}
	rOriginSpoof, _ := doPost("/mcp/allowed_srv", map[string]string{"Origin": "http://127.0.0.1.attacker.com:8787"}, `{}`)
	if rOriginSpoof.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for subdomain spoof, got %d", rOriginSpoof.StatusCode)
	}
	// Duplicate Origin headers -> 403
	dupReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/mcp/allowed_srv", strings.NewReader(`{}`))
	dupReq.Header.Set("Content-Type", "application/json")
	dupReq.Header.Add("Origin", "http://127.0.0.1:8787")
	dupReq.Header.Add("Origin", "https://evil.example")
	dupResp, dupErr := http.DefaultClient.Do(dupReq)
	if dupErr != nil {
		t.Fatalf("duplicate Origin request failed: %v", dupErr)
	}
	_ = dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for duplicate Origin headers, got %d", dupResp.StatusCode)
	}

	// Case-insensitive Host: LOCALHOST:<port> with :0 listen config and matching Origin -> allowed (not 403)
	zeroCfg := config.DefaultConfig()
	zeroCfg.Daemon.Listen = "127.0.0.1:0"
	zeroCfg.Servers["allowed_srv"] = cfg.Servers["allowed_srv"]
	zeroSrv := httptest.NewServer(NewHTTPProxyHandler(HTTPProxyOptions{
		Config:     zeroCfg,
		Standalone: true,
	}))
	defer zeroSrv.Close()
	_, zeroPort, _ := net.SplitHostPort(strings.TrimPrefix(zeroSrv.URL, "http://"))
	caseReq, _ := http.NewRequest(http.MethodPost, zeroSrv.URL+"/mcp/allowed_srv", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
	caseReq.Host = "LOCALHOST:" + zeroPort
	caseReq.Header.Set("Content-Type", "application/json")
	caseReq.Header.Set("Origin", "http://localhost:"+zeroPort)
	caseResp, caseErr := http.DefaultClient.Do(caseReq)
	if caseErr != nil {
		t.Fatalf("case-insensitive Host request failed: %v", caseErr)
	}
	_ = caseResp.Body.Close()
	if caseResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for Host LOCALHOST:%s + valid Origin, got %d", zeroPort, caseResp.StatusCode)
	}

	// 3. Invalid MCP-Protocol-Version -> 400
	rBadVer, _ := doPost("/mcp/allowed_srv", map[string]string{"MCP-Protocol-Version": "1999-01-01"}, `{}`)
	if rBadVer.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad MCP-Protocol-Version, got %d", rBadVer.StatusCode)
	}

	// 4. Oversized body -> 413 (-32002); Duplicate key -> 400 (-32600); deep JSON -> 400 (-32002)
	r413, body413 := doPost("/mcp/allowed_srv", nil, `{"jsonrpc":"2.0","id":1,"method":"ping","params":"`+strings.Repeat("x", 1100)+`"}`)
	if r413.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(body413, "-32002") {
		t.Fatalf("expected 413 -32002, got %d %s", r413.StatusCode, body413)
	}
	rDup, bodyDup := doPost("/mcp/allowed_srv", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"a":1,"a":2}}`)
	if rDup.StatusCode != http.StatusBadRequest || !strings.Contains(bodyDup, "-32600") {
		t.Fatalf("expected 400 -32600 for duplicate key, got %d %s", rDup.StatusCode, bodyDup)
	}
	deep := strings.Repeat(`{"a":`, 100) + `1` + strings.Repeat(`}`, 100)
	rDeep, bodyDeep := doPost("/mcp/allowed_srv", nil, deep)
	if rDeep.StatusCode != http.StatusBadRequest || !strings.Contains(bodyDeep, "-32002") {
		t.Fatalf("expected 400 -32002 for deep json, got %d %s", rDeep.StatusCode, bodyDeep)
	}

	// 5. Session Fixation: missing Mcp-Session-Id -> 400; unknown/fabricated -> 404
	rNoSID, _ := doPost("/mcp/allowed_srv", nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if rNoSID.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing Mcp-Session-Id, got %d", rNoSID.StatusCode)
	}
	rFakeSID, _ := doPost("/mcp/allowed_srv", map[string]string{"Mcp-Session-Id": "attacker-fixed-session-id-12345678"}, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if rFakeSID.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for fabricated Mcp-Session-Id, got %d", rFakeSID.StatusCode)
	}

	// 6. Initialize with ?session_key= parity & CSPRNG Mcp-Session-Id + chrome-extension Origin
	rInit, bodyInit := doPost("/mcp/allowed_srv?session_key=shared-key-1", map[string]string{"Origin": extOrigin}, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if rInit.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on initialize, got %d: %s", rInit.StatusCode, bodyInit)
	}
	gwSID := rInit.Header.Get("Mcp-Session-Id")
	if len(gwSID) < 32 || strings.HasPrefix(gwSID, "upstream-sid-") {
		t.Fatalf("expected CSPRNG gateway Mcp-Session-Id >= 32 chars (not upstream ID), got %q", gwSID)
	}
	derivedSID, upSID, ok := handler.GetSessionInfo(gwSID)
	if !ok || upSID != "upstream-sid-2" {
		t.Fatalf("unexpected GetSessionInfo: ok=%v upSID=%q", ok, upSID)
	}
	if wantSID := DeriveSessionID("shared-key-1", "", 0, ""); derivedSID != wantSID {
		t.Fatalf("session_id parity mismatch: got %q, want %q", derivedSID, wantSID)
	}

	// Also test X-MCP-Guard-Session-Key parity.
	rInitHdr, _ := doPost("/mcp/allowed_srv", map[string]string{"X-MCP-Guard-Session-Key": "shared-key-2"}, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
	if rInitHdr.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on second initialize, got %d", rInitHdr.StatusCode)
	}
	gwSID2024 := rInitHdr.Header.Get("Mcp-Session-Id")
	derivedSID2, _, _ := handler.GetSessionInfo(gwSID2024)
	if wantSID2 := DeriveSessionID("shared-key-2", "", 0, ""); derivedSID2 != wantSID2 {
		t.Fatalf("header session_id parity mismatch: got %q, want %q", derivedSID2, wantSID2)
	}

	// 7. Complete 2025-06-18 handshake, test tools/call gated before tools/list, then batch rejection (-32600)
	rNotif, _ := doPost("/mcp/allowed_srv", map[string]string{"Mcp-Session-Id": gwSID}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if rNotif.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 on notifications/initialized, got %d", rNotif.StatusCode)
	}
	rCallBlocked, bodyBlocked := doPost("/mcp/allowed_srv", map[string]string{"Mcp-Session-Id": gwSID}, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"t1"}}`)
	if rCallBlocked.StatusCode != http.StatusForbidden || !strings.Contains(bodyBlocked, "-32012") {
		t.Fatalf("expected 403 -32012 before tools/list, got %d %s", rCallBlocked.StatusCode, bodyBlocked)
	}
	rBatch2025, bodyBatch2025 := doPost("/mcp/allowed_srv", map[string]string{"Mcp-Session-Id": gwSID}, `[{"jsonrpc":"2.0","id":3,"method":"ping"}]`)
	if rBatch2025.StatusCode != http.StatusBadRequest || !strings.Contains(bodyBatch2025, "-32600") {
		t.Fatalf("expected 400 -32600 for 2025-06-18 batch, got %d %s", rBatch2025.StatusCode, bodyBatch2025)
	}
	rList, _ := doPost("/mcp/allowed_srv", map[string]string{"Mcp-Session-Id": gwSID}, `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)
	if rList.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on tools/list, got %d", rList.StatusCode)
	}
	rCallOK, bodyCallOK := doPost("/mcp/allowed_srv", map[string]string{"Mcp-Session-Id": gwSID}, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"t1"}}`)
	if rCallOK.StatusCode != http.StatusOK || !strings.Contains(bodyCallOK, "structuredContent") || !strings.Contains(bodyCallOK, `"_meta"`) {
		t.Fatalf("expected 200 lossless tools/call, got %d %s", rCallOK.StatusCode, bodyCallOK)
	}

	// 8. 2024-11-05 batch unpacking over HTTP
	rInitNotif2024, _ := doPost("/mcp/allowed_srv", map[string]string{"Mcp-Session-Id": gwSID2024}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if rInitNotif2024.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", rInitNotif2024.StatusCode)
	}
	rBatch2024, bodyBatch2024 := doPost("/mcp/allowed_srv", map[string]string{"Mcp-Session-Id": gwSID2024}, `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/progress"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`)
	if rBatch2024.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for 2024-11-05 batch, got %d %s", rBatch2024.StatusCode, bodyBatch2024)
	}
	var batchResps []protocol.JSONRPCEnvelope
	if err := json.Unmarshal([]byte(bodyBatch2024), &batchResps); err != nil || len(batchResps) != 2 {
		t.Fatalf("expected 2 batch responses, got %q (err=%v)", bodyBatch2024, err)
	}

	// 9. SSRF blocked (-32017, HTTP 502) for loopback and decimal IP when allow_private_upstream=false
	rSSRF1, bodySSRF1 := doPost("/mcp/ssrf_srv", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if rSSRF1.StatusCode != http.StatusBadGateway || !strings.Contains(bodySSRF1, "-32017") {
		t.Fatalf("expected 502 -32017 on loopback SSRF, got %d %s", rSSRF1.StatusCode, bodySSRF1)
	}
	rSSRF2, bodySSRF2 := doPost("/mcp/decimal_ssrf", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if rSSRF2.StatusCode != http.StatusBadGateway || !strings.Contains(bodySSRF2, "-32017") {
		t.Fatalf("expected 502 -32017 on decimal SSRF, got %d %s", rSSRF2.StatusCode, bodySSRF2)
	}

	// 10. Kill switch active -> HTTP 403 + -32014
	killed = true
	rKilled, bodyKilled := doPost("/mcp/allowed_srv", map[string]string{"Mcp-Session-Id": gwSID}, `{"jsonrpc":"2.0","id":6,"method":"ping"}`)
	if rKilled.StatusCode != http.StatusForbidden || !strings.Contains(bodyKilled, "-32014") {
		t.Fatalf("expected 403 -32014 when killed, got %d %s", rKilled.StatusCode, bodyKilled)
	}

	// 11. Strict daemon unreachable -> HTTP 503 + -32020
	strictHandler := NewHTTPProxyHandler(HTTPProxyOptions{
		Config:       cfg,
		StrictDaemon: true,
	})
	strictSrv := httptest.NewServer(strictHandler)
	defer strictSrv.Close()
	respStrict, err := http.Post(strictSrv.URL+"/mcp/allowed_srv", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatalf("strict request failed: %v", err)
	}
	strictBody, _ := io.ReadAll(respStrict.Body)
	_ = respStrict.Body.Close()
	if respStrict.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(strictBody), "-32020") {
		t.Fatalf("expected 503 -32020 when strict daemon unavailable, got %d %s", respStrict.StatusCode, string(strictBody))
	}
}

func assertJSONRPCErrorCode(t *testing.T, env protocol.JSONRPCEnvelope, wantCode int) {
	t.Helper()
	if len(bytes.TrimSpace(env.Error)) == 0 {
		t.Fatalf("expected JSON-RPC error code %d, got result=%s", wantCode, string(env.Result))
	}
	var body struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(env.Error, &body); err != nil {
		t.Fatalf("invalid error body %s: %v", string(env.Error), err)
	}
	if body.Code != wantCode {
		t.Fatalf("expected JSON-RPC error code %d, got %d (%s)", wantCode, body.Code, body.Message)
	}
}

// fakeIPCConn wraps net.Conn with ipc.Conn PeerCred for deterministic unit testing.
type fakeIPCConn struct {
	net.Conn
}

func (c *fakeIPCConn) PeerCred() ipc.PeerCred {
	return ipc.PeerCred{PID: os.Getpid(), UID: uint32(os.Getuid())}
}

type fakeIPCServer struct {
	srvConn    *fakeIPCConn
	mu         sync.Mutex
	registered chan int
	subscribed chan struct{}
	subOnce    sync.Once
	regOnce    sync.Once
	closed     bool
}

func newFakeIPCConn() (*fakeIPCServer, ipc.Conn) {
	sConn, cConn := net.Pipe()
	fs := &fakeIPCServer{
		srvConn:    &fakeIPCConn{Conn: sConn},
		registered: make(chan int, 1),
		subscribed: make(chan struct{}),
	}
	go fs.serve()
	return fs, &fakeIPCConn{Conn: cConn}
}

func (f *fakeIPCServer) serve() {
	br := bufio.NewReader(f.srvConn)
	for {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req ipc.Request
		if err := json.Unmarshal(bytes.TrimSpace(line), &req); err != nil {
			continue
		}
		switch req.Op {
		case ipc.OpRegisterPIDTree:
			f.regOnce.Do(func() { f.registered <- req.PID })
			resp, _ := json.Marshal(ipc.Response{ID: req.ID, OK: true})
			_, _ = f.srvConn.Write(append(resp, '\n'))
		case ipc.OpSubscribe:
			resp, _ := json.Marshal(ipc.Response{ID: req.ID, OK: true})
			_, _ = f.srvConn.Write(append(resp, '\n'))
			f.subOnce.Do(func() { close(f.subscribed) })
		default:
			resp, _ := json.Marshal(ipc.Response{ID: req.ID, OK: true})
			_, _ = f.srvConn.Write(append(resp, '\n'))
		}
	}
}

func (f *fakeIPCServer) waitRegistered(t *testing.T, timeout time.Duration) int {
	t.Helper()
	select {
	case pid := <-f.registered:
		return pid
	case <-time.After(timeout):
		t.Fatal("timed out waiting for OpRegisterPIDTree")
		return 0
	}
}

func (f *fakeIPCServer) waitSubscribed(t *testing.T, timeout time.Duration) {
	t.Helper()
	select {
	case <-f.subscribed:
	case <-time.After(timeout):
		t.Fatal("timed out waiting for OpSubscribe")
	}
}

func (f *fakeIPCServer) sendKill(reason string) {
	ev, _ := json.Marshal(ipc.Event{Type: ipc.EventTypeEvent, Event: ipc.EventKill, Reason: reason})
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		_, _ = f.srvConn.Write(append(ev, '\n'))
	}
}

func (f *fakeIPCServer) drop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	_ = f.srvConn.Close()
}

func (f *fakeIPCServer) close() {
	f.drop()
}

var _ = errors.Is
