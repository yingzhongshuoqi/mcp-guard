package main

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
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

const envCLITestHelper = "WARDCAGE_CLI_TEST_HELPER"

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
		if !strings.Contains(got, "wardcage") || !strings.Contains(got, runtime.GOOS+"/"+runtime.GOARCH) {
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
		{"help", "trust"},
		{"help", "scan"},
		{"version", "--help"},
		{"daemon", "--help"},
		{"wrap", "-h"},
		{"proxy", "--help"},
		{"ui", "-h"},
		{"kill", "--help"},
		{"trust", "--help"},
		{"scan", "-h"},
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
		{"trust"},
		{"trust", "--force"},
		{"trust", "srv1", "srv2"},
		{"trust", "--no-such-flag", "srv1"},
		{"trust", "srv1", "--tool"},
		{"scan", "--format", "xml"},
		{"scan", "extra-pos"},
		{"scan", "--no-such-flag"},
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

		cfgPath := filepath.Join(t.TempDir(), "wardcage.yaml")
		cfgYAML := `version: 1
security:
  default_action: deny
servers:
  mock:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: echo
`
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		var errBuf syncBuffer
		done := make(chan int, 1)
		go func() {
			done <- run([]string{
				"wrap",
				"--standalone",
				"--config", cfgPath,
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
		sendLine(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mock__echo","arguments":{}}}`)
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
		configureNoWindowCLICmd(cmd)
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

	cfgPath := filepath.Join(t.TempDir(), "wardcage.yaml")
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

	cfgPath := filepath.Join(t.TempDir(), "wardcage.yaml")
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

		const prefix = "wardcage proxy listening on "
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

func TestTrustSubcommand(t *testing.T) {
	t.Run("daemon IPC mode and flag placement before/after server_id", func(t *testing.T) {
		stateDir := t.TempDir()
		dCtx, dCancel := context.WithCancel(context.Background())
		defer dCancel()
		var dOut, dErr syncBuffer
		dDone := make(chan int, 1)
		go func() {
			dDone <- runWithContext(dCtx, []string{"daemon", "--state-dir", stateDir, "--listen", "127.0.0.1:0"}, strings.NewReader(""), &dOut, &dErr)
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
			dCancel()
			<-dDone
			t.Fatalf("daemon not ready: %s", dErr.String())
		}
		defer func() {
			_ = client.Close()
			dCancel()
			if code := <-dDone; code != 0 {
				t.Fatalf("daemon exited %d: %s", code, dErr.String())
			}
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		if _, err := client.VerifyToolPins(ctx, "srv_a", false, []ipc.PinVerifyInput{
			{ToolName: "tool_1", PinHash: "hash_1", SchemaSnapshot: `{"name":"tool_1"}`},
			{ToolName: "tool_2", PinHash: "hash_2", SchemaSnapshot: `{"name":"tool_2"}`},
		}); err != nil {
			t.Fatalf("seed VerifyToolPins: %v", err)
		}

		// Flags AFTER <server_id>
		var out1, err1 bytes.Buffer
		if code := run([]string{"trust", "srv_a", "--tool", "tool_1", "--state-dir", stateDir}, nil, &out1, &err1); code != 0 {
			t.Fatalf("trust flags-after failed (%d): %s", code, err1.String())
		}
		var res1 struct {
			Status   string `json:"status"`
			ServerID string `json:"server_id"`
			ToolName string `json:"tool_name"`
			Updated  int    `json:"updated"`
		}
		if err := json.Unmarshal(out1.Bytes(), &res1); err != nil {
			t.Fatalf("unmarshal trust output %q: %v", out1.String(), err)
		}
		if res1.Status != "trusted" || res1.ServerID != "srv_a" || res1.ToolName != "tool_1" || res1.Updated != 1 {
			t.Fatalf("unexpected trust result: %+v", res1)
		}

		// Flags BEFORE <server_id>
		var out2, err2 bytes.Buffer
		if code := run([]string{"trust", "--tool", "tool_2", "--state-dir", stateDir, "srv_a"}, nil, &out2, &err2); code != 0 {
			t.Fatalf("trust flags-before failed (%d): %s", code, err2.String())
		}
		var res2 struct {
			Updated int `json:"updated"`
		}
		if err := json.Unmarshal(out2.Bytes(), &res2); err != nil || res2.Updated != 1 {
			t.Fatalf("unexpected trust flags-before output %q (err=%v)", out2.String(), err)
		}

		// Trigger DRIFT_BLOCKED on tool_1 and verify --force is required.
		if _, err := client.VerifyToolPins(ctx, "srv_a", false, []ipc.PinVerifyInput{
			{ToolName: "tool_1", PinHash: "hash_1_mutated", SchemaSnapshot: `{"name":"tool_1","mut":true}`},
		}); err != nil {
			t.Fatalf("drift VerifyToolPins: %v", err)
		}

		var outNoForce, errNoForce bytes.Buffer
		if code := run([]string{"trust", "srv_a", "--tool", "tool_1", "--state-dir", stateDir}, nil, &outNoForce, &errNoForce); code != 1 {
			t.Fatalf("expected exit 1 for DRIFT_BLOCKED without --force, got %d (stdout=%q stderr=%q)", code, outNoForce.String(), errNoForce.String())
		}
		if outNoForce.Len() != 0 {
			t.Fatalf("expected empty stdout on error, got %q", outNoForce.String())
		}

		var outForce, errForce bytes.Buffer
		if code := run([]string{"trust", "--force", "--state-dir", stateDir, "srv_a", "--tool", "tool_1"}, nil, &outForce, &errForce); code != 0 {
			t.Fatalf("expected exit 0 with --force, got %d (%s)", code, errForce.String())
		}

		pins, err := client.ListToolPins(ctx, "srv_a")
		if err != nil {
			t.Fatalf("ListToolPins: %v", err)
		}
		for _, p := range pins {
			if p.Status != store.PinStatusTrusted {
				t.Fatalf("expected TRUSTED after force trust, got %+v", p)
			}
		}
	})

	t.Run("offline direct SQLite fallback without spawning daemon", func(t *testing.T) {
		stateDir := t.TempDir()
		dbPath := filepath.Join(stateDir, "ledger.db")

		st, err := store.Open(dbPath, "NORMAL")
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		ctx := context.Background()
		if _, err := st.VerifyBatch(ctx, "offline_srv", false, []store.PinVerifyInput{
			{ToolName: "tool_p", PinHash: "h1", SchemaSnapshot: `{}`},
			{ToolName: "tool_d", PinHash: "h2", SchemaSnapshot: `{}`},
		}); err != nil {
			_ = st.Close()
			t.Fatalf("seed offline pins: %v", err)
		}
		if _, err := st.VerifyBatch(ctx, "offline_srv", false, []store.PinVerifyInput{
			{ToolName: "tool_d", PinHash: "h2_drifted", SchemaSnapshot: `{"v":2}`},
		}); err != nil {
			_ = st.Close()
			t.Fatalf("drift offline pin: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}

		// Without --force on DRIFT_BLOCKED -> exit 1
		var outFail, errFail bytes.Buffer
		if code := run([]string{"trust", "offline_srv", "--tool", "tool_d", "--state-dir", stateDir}, nil, &outFail, &errFail); code != 1 {
			t.Fatalf("expected exit 1 on DRIFT_BLOCKED without --force, got %d", code)
		}

		// Trust PENDING_TRUST with flags before <server_id>
		var outPending, errPending bytes.Buffer
		if code := run([]string{"trust", "--state-dir", stateDir, "--tool", "tool_p", "offline_srv"}, nil, &outPending, &errPending); code != 0 {
			t.Fatalf("offline trust pending failed (%d): %s", code, errPending.String())
		}

		// Trust DRIFT_BLOCKED with --force and flags after <server_id>
		var outForce, errForce bytes.Buffer
		if code := run([]string{"trust", "offline_srv", "--tool", "tool_d", "--force", "--state-dir", stateDir}, nil, &outForce, &errForce); code != 0 {
			t.Fatalf("offline trust --force failed (%d): %s", code, errForce.String())
		}

		// Ensure offline trust did NOT spawn a background daemon.
		dialCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		if c, derr := ipc.Dial(dialCtx, stateDir); derr == nil {
			_ = c.Close()
			t.Fatalf("offline trust must not spawn a background daemon")
		}

		stCheck, err := store.Open(dbPath, "NORMAL")
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		defer func() { _ = stCheck.Close() }()
		pins, err := stCheck.ListToolPins(ctx, "offline_srv")
		if err != nil {
			t.Fatalf("ListToolPins: %v", err)
		}
		if len(pins) != 2 {
			t.Fatalf("expected 2 pins, got %d", len(pins))
		}
		for _, p := range pins {
			if p.Status != store.PinStatusTrusted {
				t.Fatalf("expected TRUSTED after offline trust, got %+v", p)
			}
		}
	})
}

func TestScanSubcommand(t *testing.T) {
	tmpHome := t.TempDir()
	claudePath := filepath.Join(tmpHome, ".config", "Claude", "claude_desktop_config.json")
	codexPath := filepath.Join(tmpHome, ".codex", "config.toml")

	if err := os.MkdirAll(filepath.Dir(claudePath), 0o700); err != nil {
		t.Fatalf("mkdir claude dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(codexPath), 0o700); err != nil {
		t.Fatalf("mkdir codex dir: %v", err)
	}

	const rawSecret = "sk-proj-TestCliScanSecret987654"
	claudeJSON := fmt.Sprintf(`{
  "mcpServers": {
    "fs_bare": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
      "env": {
        "OPENAI_API_KEY": %q
      }
    }
  }
}`, rawSecret)
	codexTOML := `[mcp_servers.codex_bare]
command = "python3"
args = ["-m", "my_mcp"]
`
	if err := os.WriteFile(claudePath, []byte(claudeJSON), 0o600); err != nil {
		t.Fatalf("write claude config: %v", err)
	}
	if err := os.WriteFile(codexPath, []byte(codexTOML), 0o600); err != nil {
		t.Fatalf("write codex config: %v", err)
	}

	type fileDigest struct {
		sha   string
		mtime time.Time
	}
	snapshot := func(paths []string) map[string]fileDigest {
		res := make(map[string]fileDigest, len(paths))
		for _, p := range paths {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatalf("stat %s: %v", p, err)
			}
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read %s: %v", p, err)
			}
			sum := sha256.Sum256(data)
			res[p] = fileDigest{
				sha:   hex.EncodeToString(sum[:]),
				mtime: info.ModTime(),
			}
		}
		return res
	}

	before := snapshot([]string{claudePath, codexPath})

	// 1. Terminal format via --home
	var termOut, termErr bytes.Buffer
	if code := run([]string{"scan", "--format", "terminal", "--home", tmpHome}, nil, &termOut, &termErr); code != 0 {
		t.Fatalf("scan terminal failed (%d): %s", code, termErr.String())
	}
	if termErr.Len() != 0 {
		t.Fatalf("expected empty stderr, got %q", termErr.String())
	}
	termStr := termOut.String()
	if strings.Contains(termStr, rawSecret) {
		t.Fatalf("terminal report leaked full plaintext secret")
	}
	for _, want := range []string{"PLAINTEXT_SECRET", "BROAD_ROOT_MOUNT", "UNWRAPPED_SERVER", "wardcage wrap --server-id fs_bare"} {
		if !strings.Contains(termStr, want) {
			t.Fatalf("terminal report missing %q:\n%s", want, termStr)
		}
	}

	// 2. JSON format via --home
	var jsonOut, jsonErr bytes.Buffer
	if code := run([]string{"scan", "--format", "json", "--home", tmpHome}, nil, &jsonOut, &jsonErr); code != 0 {
		t.Fatalf("scan json failed (%d): %s", code, jsonErr.String())
	}
	var report scanner.ConfigScanReport
	if err := json.Unmarshal(jsonOut.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal scan json (%v): %q", err, jsonOut.String())
	}
	if report.Summary.FilesScanned != 2 || report.Summary.TotalFindings < 4 {
		t.Fatalf("unexpected scan summary: %+v", report.Summary)
	}

	// 3. --paths isolation (no --home; must scan ONLY specified files)
	var pathsOut, pathsErr bytes.Buffer
	if code := run([]string{"scan", "--format", "json", "--paths", claudePath + "," + codexPath}, nil, &pathsOut, &pathsErr); code != 0 {
		t.Fatalf("scan --paths failed (%d): %s", code, pathsErr.String())
	}
	var pathsReport scanner.ConfigScanReport
	if err := json.Unmarshal(pathsOut.Bytes(), &pathsReport); err != nil {
		t.Fatalf("unmarshal --paths json (%v): %q", err, pathsOut.String())
	}
	if len(pathsReport.ScannedFiles) != 2 || pathsReport.ScannedFiles[0] != claudePath || pathsReport.ScannedFiles[1] != codexPath {
		t.Fatalf("expected isolated ScannedFiles=[%s %s], got %v", claudePath, codexPath, pathsReport.ScannedFiles)
	}

	// 4. Verify read-only invariant (SHA-256 and mtime unchanged).
	after := snapshot([]string{claudePath, codexPath})
	for p, b := range before {
		a := after[p]
		if a.sha != b.sha || !a.mtime.Equal(b.mtime) {
			t.Fatalf("scan modified target file %s: before=(%s,%v) after=(%s,%v)", p, b.sha, b.mtime, a.sha, a.mtime)
		}
	}
}

func TestSandboxShimEarlyDispatch(t *testing.T) {
	// 1. Inside go test binary (IsTestBinary() == true), __sandbox-shim MUST be gated out
	// and fall through to unknown subcommand (exit 2) so test binaries never self-exec.
	var outBuf, errBuf bytes.Buffer
	code := runWithContext(context.Background(), []string{"__sandbox-shim", "--shim-fd=3", "--", "echo"}, strings.NewReader(""), &outBuf, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 when gated by IsTestBinary, got %d (stderr=%q)", code, errBuf.String())
	}
	if outBuf.Len() != 0 {
		t.Fatalf("expected empty stdout, got %q", outBuf.String())
	}

	// 2. Compiled non-test binary dispatches __sandbox-shim directly to sandbox.RunSelfLayer2Shim.
	binName := "wardcage-test"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	configureNoWindowCLICmd(buildCmd)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/wardcage failed: %v\n%s", err, string(out))
	}

	shimCmd := exec.Command(binPath, "__sandbox-shim", "--shim-fd=invalid", "--", "echo")
	configureNoWindowCLICmd(shimCmd)
	var shimOut, shimErr bytes.Buffer
	shimCmd.Stdout = &shimOut
	shimCmd.Stderr = &shimErr
	err := shimCmd.Run()
	var exitErr *exec.ExitError
	if err == nil || !asExitError(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("expected exit 1 from early __sandbox-shim dispatch, got err=%v stderr=%q", err, shimErr.String())
	}
	if shimOut.Len() != 0 {
		t.Fatalf("expected empty stdout from __sandbox-shim error, got %q", shimOut.String())
	}
	if !strings.Contains(shimErr.String(), "wardcage __sandbox-shim:") {
		t.Fatalf("expected __sandbox-shim diagnostic on stderr, got %q", shimErr.String())
	}
}

func TestM3B_TrustKillJSONAndHITLTaintCommands(t *testing.T) {
	stateDir := t.TempDir()
	wsDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "wardcage.yaml")
	cfgYAML := fmt.Sprintf("version: 1\ndaemon:\n  listen: \"127.0.0.1:0\"\nsecurity:\n  allowed_workspace_roots:\n    - %q\n", wsDir)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	dCtx, dCancel := context.WithCancel(context.Background())
	var dOut, dErr syncBuffer
	dDone := make(chan int, 1)
	go func() {
		dDone <- runWithContext(dCtx, []string{"daemon", "--config", cfgPath, "--state-dir", stateDir, "--listen", "127.0.0.1:0"}, strings.NewReader(""), &dOut, &dErr)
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
		dCancel()
		<-dDone
		t.Fatalf("daemon not ready: %s", dErr.String())
	}
	defer func() {
		_ = client.Close()
		dCancel()
		if code := <-dDone; code != 0 {
			t.Fatalf("daemon exited %d: %s", code, dErr.String())
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	// 1. trust --json 输出 agentEnvelope
	if _, err := client.VerifyToolPins(ctx, "srv_json", false, []ipc.PinVerifyInput{
		{ToolName: "t_one", PinHash: "hash_t1", SchemaSnapshot: `{"name":"t_one"}`},
	}); err != nil {
		t.Fatalf("VerifyToolPins: %v", err)
	}
	var trustOut, trustErr bytes.Buffer
	if code := run([]string{"trust", "srv_json", "--tool", "t_one", "--state-dir", stateDir, "--json"}, nil, &trustOut, &trustErr); code != 0 {
		t.Fatalf("trust --json failed (%d): %s", code, trustErr.String())
	}
	var trustEnv agentEnvelope
	if err := json.Unmarshal(trustOut.Bytes(), &trustEnv); err != nil || !trustEnv.OK || trustEnv.Command != "trust" {
		t.Fatalf("unexpected trust --json envelope: %+v err=%v", trustEnv, err)
	}

	// 2. taint list & taint clear (拒绝无 --confirm / 空 --reason，传 --confirm 审计清污)
	if _, err := client.SetSessionTaint(ctx, "sess_taint_cli", policy.TaintUntrustedExternal, nil, "fetched external html", false); err != nil {
		t.Fatalf("SetSessionTaint: %v", err)
	}
	var tListOut, tListErr bytes.Buffer
	if code := run([]string{"taint", "list", "--state-dir", stateDir, "--json"}, nil, &tListOut, &tListErr); code != 0 {
		t.Fatalf("taint list --json failed (%d): %s", code, tListErr.String())
	}
	if !strings.Contains(tListOut.String(), "sess_taint_cli") {
		t.Fatalf("expected sess_taint_cli in taint list, got:\n%s", tListOut.String())
	}

	// 缺少 --confirm 拒绝，退出码 2
	var tRefuseOut, tRefuseErr bytes.Buffer
	if code := run([]string{"taint", "clear", "--session-id", "sess_taint_cli", "--reason", "reviewed", "--state-dir", stateDir}, nil, &tRefuseOut, &tRefuseErr); code != 2 {
		t.Fatalf("expected exit 2 when --confirm missing, got %d", code)
	}
	// 空 --reason 拒绝，退出码 2
	var tNoReasonOut, tNoReasonErr bytes.Buffer
	if code := run([]string{"taint", "clear", "--session-id", "sess_taint_cli", "--reason", "   ", "--confirm", "--state-dir", stateDir}, nil, &tNoReasonOut, &tNoReasonErr); code != 2 {
		t.Fatalf("expected exit 2 when --reason empty, got %d", code)
	}

	// 完整参数清污成功
	var tClearOut, tClearErr bytes.Buffer
	if code := run([]string{"taint", "clear", "--session-id", "sess_taint_cli", "--reason", "operator verified", "--confirm", "--state-dir", stateDir, "--json"}, nil, &tClearOut, &tClearErr); code != 0 {
		t.Fatalf("taint clear failed (%d): %s", code, tClearErr.String())
	}
	var tClearEnv agentEnvelope
	if err := json.Unmarshal(tClearOut.Bytes(), &tClearEnv); err != nil || !tClearEnv.OK || tClearEnv.Command != "taint clear" {
		t.Fatalf("unexpected taint clear envelope: %+v err=%v", tClearEnv, err)
	}
	taintedAfter, err := client.ListTaintedSessions(ctx)
	if err != nil {
		t.Fatalf("ListTaintedSessions after clear: %v", err)
	}
	if len(taintedAfter) != 0 {
		t.Fatalf("expected 0 tainted sessions after clear, got %+v", taintedAfter)
	}

	// 3. hitl list / approve (lease) / deny / watch (非交互 JSON + 交互单键 y/k)
	hitlResp1 := make(chan *ipc.Response, 1)
	hitlErr1 := make(chan error, 1)
	go func() {
		r, rerr := client.RequestHITL(ctx, ipc.HITLCard{
			ApprovalID:          "hitl_cli_lease",
			SessionID:           "sess_hitl",
			ServerID:            "srv_hitl",
			ToolName:            "write_file",
			RiskLevel:           "high",
			AllowMultiCallLease: true,
			NormalizedArgs: ipc.HITLNormalizedArgs{
				ResolvedPaths: map[string][]string{"path": {filepath.Join(wsDir, "a.txt")}},
			},
			SuggestedLeaseScope: map[string][]string{"path": {filepath.Join(wsDir, "a.txt")}},
		}, 15)
		hitlResp1 <- r
		hitlErr1 <- rerr
	}()

	// 等待卡片进入 pending 队列
	waitPending := func(wantID string) {
		dl := time.Now().Add(3 * time.Second)
		for time.Now().Before(dl) {
			var lOut, lErr bytes.Buffer
			if c := run([]string{"hitl", "list", "--state-dir", stateDir, "--json"}, nil, &lOut, &lErr); c == 0 && strings.Contains(lOut.String(), wantID) {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("pending HITL card %s did not appear", wantID)
	}
	waitPending("hitl_cli_lease")

	var appOut, appErr bytes.Buffer
	if code := run([]string{"hitl", "approve", "hitl_cli_lease", "--max-calls", "3", "--ttl-sec", "120", "--state-dir", stateDir, "--json"}, nil, &appOut, &appErr); code != 0 {
		t.Fatalf("hitl approve failed (%d): %s", code, appErr.String())
	}
	var appEnv agentEnvelope
	if err := json.Unmarshal(appOut.Bytes(), &appEnv); err != nil || !appEnv.OK || appEnv.Command != "hitl approve" {
		t.Fatalf("unexpected hitl approve envelope: %+v err=%v", appEnv, err)
	}
	if r1err := <-hitlErr1; r1err != nil {
		t.Fatalf("RequestHITL 1 err: %v", r1err)
	}
	r1 := <-hitlResp1
	if r1 == nil || !r1.Approved || r1.Decision != "approve_lease" {
		t.Fatalf("expected approve_lease on RequestHITL 1, got %+v", r1)
	}

	// 第 2 次 HITL 请求：hitl deny
	hitlResp2 := make(chan *ipc.Response, 1)
	hitlErr2 := make(chan error, 1)
	go func() {
		r, rerr := client.RequestHITL(ctx, ipc.HITLCard{
			ApprovalID: "hitl_cli_deny",
			SessionID:  "sess_hitl",
			ServerID:   "srv_hitl",
			ToolName:   "delete_file",
			RiskLevel:  "critical",
		}, 15)
		hitlResp2 <- r
		hitlErr2 <- rerr
	}()
	waitPending("hitl_cli_deny")

	var denyOut, denyErr bytes.Buffer
	if code := run([]string{"hitl", "deny", "--state-dir", stateDir, "--json", "hitl_cli_deny"}, nil, &denyOut, &denyErr); code != 0 {
		t.Fatalf("hitl deny failed (%d): %s", code, denyErr.String())
	}
	if r2err := <-hitlErr2; r2err != nil {
		t.Fatalf("RequestHITL 2 err: %v", r2err)
	}
	r2 := <-hitlResp2
	if r2 == nil || r2.Approved || r2.Decision != "deny" {
		t.Fatalf("expected deny on RequestHITL 2, got %+v", r2)
	}

	// 第 3 次 HITL 请求：hitl watch 交互模式输入 'y' 批准
	hitlResp3 := make(chan *ipc.Response, 1)
	hitlErr3 := make(chan error, 1)
	go func() {
		r, rerr := client.RequestHITL(ctx, ipc.HITLCard{
			ApprovalID: "hitl_cli_watch_y",
			SessionID:  "sess_hitl",
			ServerID:   "srv_hitl",
			ToolName:   "run_test",
			RiskLevel:  "high",
		}, 15)
		hitlResp3 <- r
		hitlErr3 <- rerr
	}()
	waitPending("hitl_cli_watch_y")

	wCtx, wCancel := context.WithCancel(context.Background())
	inR, inW := io.Pipe()
	var wOut, wErr syncBuffer
	wDone := make(chan int, 1)
	go func() {
		wDone <- runWithContext(wCtx, []string{"hitl", "watch", "--interval", "50ms", "--state-dir", stateDir}, inR, &wOut, &wErr)
	}()

	dlWatch := time.Now().Add(3 * time.Second)
	for time.Now().Before(dlWatch) {
		if strings.Contains(wOut.String(), "hitl_cli_watch_y") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, _ = io.WriteString(inW, "y\n")
	if r3err := <-hitlErr3; r3err != nil {
		wCancel()
		_ = inW.Close()
		<-wDone
		t.Fatalf("RequestHITL 3 err: %v", r3err)
	}
	r3 := <-hitlResp3
	if r3 == nil || !r3.Approved || r3.Decision != "approve_once" {
		wCancel()
		_ = inW.Close()
		<-wDone
		t.Fatalf("expected approve_once via hitl watch [y], got %+v", r3)
	}
	wCancel()
	_ = inW.Close()
	if code := <-wDone; code != 0 {
		t.Fatalf("hitl watch exited %d: %s", code, wErr.String())
	}

	// 4. kill --json 输出标准 agentEnvelope
	var killOut, killErr bytes.Buffer
	if code := run([]string{"kill", "--state-dir", stateDir, "--json"}, nil, &killOut, &killErr); code != 0 {
		t.Fatalf("kill --json failed (%d): %s", code, killErr.String())
	}
	var killEnv agentEnvelope
	if err := json.Unmarshal(killOut.Bytes(), &killEnv); err != nil || !killEnv.OK || killEnv.Command != "kill" {
		t.Fatalf("unexpected kill --json envelope: %+v err=%v", killEnv, err)
	}
	if strings.Contains(killOut.String(), "#token=") {
		t.Fatalf("kill --json leaked #token=: %s", killOut.String())
	}
}
