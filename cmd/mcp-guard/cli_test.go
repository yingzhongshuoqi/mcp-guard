package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

const envCLITestHelper = "MCP_GUARD_CLI_TEST_HELPER"

func TestMain(m *testing.M) {
	switch os.Getenv(envCLITestHelper) {
	case "mock-stdio":
		os.Exit(runMockStdioServer())
	case "cli-subprocess":
		os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	default:
		os.Exit(m.Run())
	}
}

func runMockStdioServer() int {
	br := bufio.NewReader(os.Stdin)
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var req struct {
				JSONRPC string          `json:"jsonrpc"`
				ID      json.RawMessage `json:"id"`
				Method  string          `json:"method"`
			}
			if jerr := json.Unmarshal(bytes.TrimSpace(line), &req); jerr == nil {
				if len(bytes.TrimSpace(req.ID)) > 0 {
					var result any
					switch req.Method {
					case "initialize":
						result = map[string]any{
							"protocolVersion": "2025-06-18",
							"capabilities":    map[string]any{},
							"serverInfo":      map[string]any{"name": "mock-stdio", "version": "1.0.0"},
						}
					case "tools/list":
						result = map[string]any{
							"tools": []map[string]any{
								{"name": "echo", "description": "echo tool", "inputSchema": map[string]any{"type": "object"}},
							},
						}
					case "tools/call":
						result = map[string]any{
							"content": []map[string]any{{"type": "text", "text": "ok"}},
						}
					default:
						result = map[string]any{}
					}
					resp, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"id":      json.RawMessage(req.ID),
						"result":  result,
					})
					_, _ = os.Stdout.Write(append(resp, '\n'))
				}
			}
		}
		if err != nil {
			break
		}
	}
	return 0
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestVersionAndHelp(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}, {"-v"}} {
		var out, errBuf bytes.Buffer
		code := run(args, nil, &out, &errBuf)
		if code != 0 {
			t.Fatalf("args %v: expected exit 0, got %d (stderr=%q)", args, code, errBuf.String())
		}
		if errBuf.Len() != 0 {
			t.Fatalf("args %v: expected empty stderr, got %q", args, errBuf.String())
		}
		got := out.String()
		if !strings.Contains(got, "mcp-guard") || !strings.Contains(got, runtime.GOOS+"/"+runtime.GOARCH) {
			t.Fatalf("args %v: unexpected version output %q", args, got)
		}
	}

	helpCases := [][]string{
		{"help"},
		{"--help"},
		{"-h"},
		{"help", "version"},
		{"help", "daemon"},
		{"help", "wrap"},
		{"help", "proxy"},
		{"help", "ui"},
		{"help", "kill"},
		{"version", "--help"},
		{"daemon", "--help"},
		{"wrap", "-h"},
		{"proxy", "--help"},
		{"ui", "-h"},
		{"kill", "--help"},
	}
	for _, args := range helpCases {
		var out, errBuf bytes.Buffer
		code := run(args, nil, &out, &errBuf)
		if code != 0 {
			t.Fatalf("help args %v: expected exit 0, got %d (stderr=%q)", args, code, errBuf.String())
		}
		if out.Len() == 0 {
			t.Fatalf("help args %v: expected non-empty stdout", args)
		}
		if errBuf.Len() != 0 {
			t.Fatalf("help args %v: expected empty stderr, got %q", args, errBuf.String())
		}
	}
}

func TestCLIUsageErrors(t *testing.T) {
	badCases := [][]string{
		nil,
		{},
		{"unknown-cmd"},
		{"help", "unknown-cmd"},
		{"version", "extra"},
		{"daemon", "--no-such-flag"},
		{"daemon", "extra-pos"},
		{"wrap", "--no-such-flag"},
		{"wrap", "--server-id", "s1"},
		{"wrap", "--server-id", "s1", "--"},
		{"wrap", "--strict-daemon", "--standalone", "--", "echo", "hi"},
		{"proxy", "--no-such-flag"},
		{"proxy", "extra-pos"},
		{"proxy", "--strict-daemon", "--standalone"},
		{"ui", "--no-such-flag"},
		{"ui", "extra-pos"},
		{"kill", "--no-such-flag"},
		{"kill", "extra-pos"},
	}

	for _, args := range badCases {
		var out, errBuf bytes.Buffer
		code := run(args, nil, &out, &errBuf)
		if code != 2 {
			t.Fatalf("args %v: expected exit 2, got %d (stdout=%q stderr=%q)", args, code, out.String(), errBuf.String())
		}
		if out.Len() != 0 {
			t.Fatalf("args %v: expected zero stdout on usage error, got %q", args, out.String())
		}
		if errBuf.Len() == 0 {
			t.Fatalf("args %v: expected diagnostic on stderr", args)
		}
	}
}

func TestWrapZeroStdoutPollutionAndRoundTrip(t *testing.T) {
	t.Run("invalid command produces zero stdout", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := run([]string{
			"wrap",
			"--standalone",
			"--server-id", "bad",
			"--",
			filepath.Join(t.TempDir(), "nonexistent-binary-12345"),
		}, strings.NewReader(""), &out, &errBuf)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		if out.Len() != 0 {
			t.Fatalf("wrap must never pollute stdout, got %q", out.String())
		}
		if errBuf.Len() == 0 {
			t.Fatalf("expected error message on stderr")
		}
	})

	t.Run("valid stdio roundtrip with io.Pipe", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		t.Setenv(envCLITestHelper, "mock-stdio")

		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		var errBuf syncBuffer
		done := make(chan int, 1)
		go func() {
			done <- run([]string{
				"wrap",
				"--standalone",
				"--server-id", "mock",
				"--session-key", "cli-test-key",
				"--workspace-root", t.TempDir(),
				"--",
				exe,
			}, inR, outW, &errBuf)
			_ = outW.Close()
		}()

		outReader := bufio.NewReader(outR)
		sendLine := func(msg string) {
			t.Helper()
			if _, werr := io.WriteString(inW, msg+"\n"); werr != nil {
				t.Fatalf("write stdin: %v", werr)
			}
		}
		readResp := func() map[string]any {
			t.Helper()
			line, rerr := outReader.ReadString('\n')
			if rerr != nil {
				t.Fatalf("read stdout: %v (stderr=%q)", rerr, errBuf.String())
			}
			var obj map[string]any
			if jerr := json.Unmarshal([]byte(line), &obj); jerr != nil {
				t.Fatalf("stdout line is not valid JSON (%v): %q", jerr, line)
			}
			if obj["jsonrpc"] != "2.0" {
				t.Fatalf("stdout line missing jsonrpc 2.0: %q", line)
			}
			if obj["error"] != nil {
				t.Fatalf("unexpected JSON-RPC error: %q", line)
			}
			return obj
		}

		// 1. initialize
		sendLine(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"cli-test","version":"1.0"}}}`)
		_ = readResp()

		// 2. notifications/initialized + tools/list
		sendLine(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		sendLine(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_ = readResp()

		// 3. tools/call (allowed only after tools/list response transitions ToolCatalogState -> PIN_VERIFIED)
		sendLine(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{}}}`)
		_ = readResp()

		_ = inW.Close()
		if code := <-done; code != 0 {
			t.Fatalf("wrap exited %d, stderr=%q", code, errBuf.String())
		}
	})

	t.Run("compiled subprocess exit codes", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}

		cmd := exec.Command(exe, "wrap", "--strict-daemon", "--standalone", "--", "echo")
		cmd.Env = append(os.Environ(), envCLITestHelper+"=cli-subprocess")
		var out, errBuf bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errBuf
		err = cmd.Run()
		var exitErr *exec.ExitError
		if err == nil {
			t.Fatalf("expected non-zero exit code")
		}
		if ok := asExitError(err, &exitErr); !ok || exitErr.ExitCode() != 2 {
			t.Fatalf("expected exit code 2, got err=%v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty stdout, got %q", out.String())
		}
	})
}

func asExitError(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}

func TestDaemonUIAndKillWiring(t *testing.T) {
	stateDir := t.TempDir()

	// Upstream mock HTTP MCP server for verifying daemon's /mcp/{server_id} routing.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "up-sess-1")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`)
	}))
	defer upstream.Close()

	cfgPath := filepath.Join(t.TempDir(), "mcp-guard.yaml")
	cfgYAML := fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
security:
  default_action: deny
servers:
  http_mock:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
`, upstream.URL)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var daemonOut, daemonErr syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- runWithContext(ctx, []string{
			"daemon",
			"--config", cfgPath,
			"--state-dir", stateDir,
		}, strings.NewReader(""), &daemonOut, &daemonErr)
	}()

	// Wait for daemon IPC readiness.
	deadline := time.Now().Add(5 * time.Second)
	var ready bool
	for time.Now().Before(deadline) {
		dialCtx, dcancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		c, err := ipc.Dial(dialCtx, stateDir)
		if err == nil {
			_, perr := c.Ping(dialCtx)
			_ = c.Close()
			if perr == nil {
				dcancel()
				ready = true
				break
			}
		}
		dcancel()
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		cancel()
		<-done
		t.Fatalf("daemon did not become ready; stderr=%q", daemonErr.String())
	}

	// Run `ui` subcommand.
	var uiOut, uiErr bytes.Buffer
	if code := run([]string{"ui", "--state-dir", stateDir}, nil, &uiOut, &uiErr); code != 0 {
		t.Fatalf("ui failed (%d): %s", code, uiErr.String())
	}
	launchURL := strings.TrimSpace(uiOut.String())
	baseURL, token, ok := strings.Cut(launchURL, "/#token=")
	if !ok || !strings.HasPrefix(baseURL, "http://127.0.0.1:") || len(token) < 32 {
		t.Fatalf("unexpected launch URL %q", launchURL)
	}

	// Verify HTTP /api/v1/health with extracted Bearer token.
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET health: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET health status=%d body=%q", resp.StatusCode, string(bodyBytes))
	}

	// Verify daemon routes /mcp/http_mock through HTTPProxyHandler.
	initReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp/http_mock", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
	initReq.Header.Set("Content-Type", "application/json")
	initResp, err := http.DefaultClient.Do(initReq)
	if err != nil {
		t.Fatalf("POST /mcp/http_mock: %v", err)
	}
	initBody, _ := io.ReadAll(initResp.Body)
	_ = initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK || initResp.Header.Get("Mcp-Session-Id") == "" {
		t.Fatalf("POST /mcp/http_mock failed: status=%d session=%q body=%q", initResp.StatusCode, initResp.Header.Get("Mcp-Session-Id"), string(initBody))
	}

	// Run `kill` subcommand.
	var killOut, killErr bytes.Buffer
	if code := run([]string{"kill", "--state-dir", stateDir}, nil, &killOut, &killErr); code != 0 {
		t.Fatalf("kill failed (%d): %s", code, killErr.String())
	}
	var killRes struct {
		Status string `json:"status"`
		Killed bool   `json:"killed"`
	}
	if err := json.Unmarshal(killOut.Bytes(), &killRes); err != nil || !killRes.Killed {
		t.Fatalf("unexpected kill output %q (err=%v)", killOut.String(), err)
	}

	// Subsequent /mcp/http_mock must return 403 + -32014.
	postKillReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp/http_mock", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
	postKillReq.Header.Set("Content-Type", "application/json")
	postKillResp, err := http.DefaultClient.Do(postKillReq)
	if err != nil {
		t.Fatalf("POST /mcp/http_mock after kill: %v", err)
	}
	pkBody, _ := io.ReadAll(postKillResp.Body)
	_ = postKillResp.Body.Close()
	if postKillResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 after kill, got %d body=%q", postKillResp.StatusCode, string(pkBody))
	}
	var pkErr struct {
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(pkBody, &pkErr); err != nil || pkErr.Error.Code != protocol.ErrKillSwitchActive {
		t.Fatalf("expected -32014 after kill, got %q", string(pkBody))
	}

	// Shutdown daemon cleanly.
	cancel()
	if exitCode := <-done; exitCode != 0 {
		t.Fatalf("daemon exited with %d, stderr=%q", exitCode, daemonErr.String())
	}
	if daemonOut.String() != "" {
		t.Fatalf("daemon wrote unexpected stdout: %q", daemonOut.String())
	}
}

func TestProxySubcommandWiring(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`)
	}))
	defer upstream.Close()

	cfgPath := filepath.Join(t.TempDir(), "mcp-guard.yaml")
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
`, upstream.URL)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	startProxy := func(extraArgs ...string) (baseURL string, stop func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		var pOut, pErr syncBuffer
		done := make(chan int, 1)
		args := append([]string{"proxy", "--config", cfgPath, "--listen", "127.0.0.1:0"}, extraArgs...)
		go func() {
			done <- runWithContext(ctx, args, strings.NewReader(""), &pOut, &pErr)
		}()

		const prefix = "mcp-guard proxy listening on "
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			s := pErr.String()
			if idx := strings.Index(s, prefix); idx >= 0 {
				rest := s[idx+len(prefix):]
				if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
					addr := strings.TrimSpace(rest[:nl])
					return "http://" + addr, func() {
						cancel()
						if code := <-done; code != 0 {
							t.Fatalf("proxy exited %d, stderr=%q", code, pErr.String())
						}
						if pOut.String() != "" {
							t.Fatalf("proxy wrote unexpected stdout: %q", pOut.String())
						}
					}
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
		<-done
		t.Fatalf("proxy did not start in time; stderr=%q", pErr.String())
		return "", nil
	}

	t.Run("standalone mode", func(t *testing.T) {
		baseURL, stop := startProxy("--standalone")
		defer stop()

		resp, err := http.Post(baseURL+"/mcp/srv", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
		if err != nil {
			t.Fatalf("POST /mcp/srv: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Mcp-Session-Id") == "" {
			t.Fatalf("expected 200 + Mcp-Session-Id, got %d body=%q", resp.StatusCode, string(body))
		}
	})

	t.Run("strict-daemon unreachable fails closed with -32020", func(t *testing.T) {
		emptyStateDir := t.TempDir()
		baseURL, stop := startProxy("--strict-daemon", "--state-dir", emptyStateDir)
		defer stop()

		resp, err := http.Post(baseURL+"/mcp/srv", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
		if err != nil {
			t.Fatalf("POST /mcp/srv: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 when daemon unreachable, got %d body=%q", resp.StatusCode, string(body))
		}
		var errResp struct {
			Error struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(body, &errResp); err != nil || errResp.Error.Code != protocol.ErrControlPlaneUnavailable {
			t.Fatalf("expected -32020, got %q", string(body))
		}
	})

	t.Run("strict-daemon connected to live daemon and kill propagation", func(t *testing.T) {
		stateDir := t.TempDir()
		dCtx, dCancel := context.WithCancel(context.Background())
		defer dCancel()
		var dOut, dErr syncBuffer
		dDone := make(chan int, 1)
		go func() {
			dDone <- runWithContext(dCtx, []string{"daemon", "--state-dir", stateDir, "--listen", "127.0.0.1:0"}, strings.NewReader(""), &dOut, &dErr)
		}()

		deadline := time.Now().Add(5 * time.Second)
		var ready bool
		for time.Now().Before(deadline) {
			dialCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			c, err := ipc.Dial(dialCtx, stateDir)
			if err == nil {
				_, perr := c.Ping(dialCtx)
				_ = c.Close()
				if perr == nil {
					cancel()
					ready = true
					break
				}
			}
			cancel()
			time.Sleep(25 * time.Millisecond)
		}
		if !ready {
			dCancel()
			<-dDone
			t.Fatalf("daemon not ready: %s", dErr.String())
		}

		baseURL, stop := startProxy("--strict-daemon", "--state-dir", stateDir)
		defer func() {
			stop()
			dCancel()
			<-dDone
		}()

		resp, err := http.Post(baseURL+"/mcp/srv", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
		if err != nil {
			t.Fatalf("POST /mcp/srv: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 with live daemon, got %d", resp.StatusCode)
		}

		var kOut, kErr bytes.Buffer
		if code := run([]string{"kill", "--state-dir", stateDir}, nil, &kOut, &kErr); code != 0 {
			t.Fatalf("kill failed (%d): %s", code, kErr.String())
		}

		resp2, err := http.Post(baseURL+"/mcp/srv", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
		if err != nil {
			t.Fatalf("POST /mcp/srv after kill: %v", err)
		}
		body2, _ := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 after kill, got %d body=%q", resp2.StatusCode, string(body2))
		}
	})
}

func TestUIAndKillFailWhenDaemonUnreachable(t *testing.T) {
	emptyStateDir := t.TempDir()
	for _, sub := range []string{"ui", "kill"} {
		var out, errBuf bytes.Buffer
		code := run([]string{sub, "--state-dir", emptyStateDir}, nil, &out, &errBuf)
		if code != 1 {
			t.Fatalf("%s with unreachable daemon: expected exit 1, got %d", sub, code)
		}
		if out.Len() != 0 {
			t.Fatalf("%s error should not write stdout, got %q", sub, out.String())
		}
		if errBuf.Len() == 0 {
			t.Fatalf("%s expected error on stderr", sub)
		}
	}
}
