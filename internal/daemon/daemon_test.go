package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
	"github.com/yingzhongshuoqi/mcp-guard/internal/scanner"
	"github.com/yingzhongshuoqi/mcp-guard/internal/store"
)

const (
	envHelperMode       = "MCP_GUARD_DAEMON_TEST_HELPER"
	envHelperStateDir   = "MCP_GUARD_DAEMON_TEST_STATE_DIR"
	envHelperTCPAddr    = "MCP_GUARD_DAEMON_TEST_TCP_ADDR"
	envHelperResultFile = "MCP_GUARD_DAEMON_TEST_RESULT_FILE"
)

func TestMain(m *testing.M) {
	switch os.Getenv(envHelperMode) {
	case "child":
		os.Exit(runTestChildHelper())
	case "grandchild":
		os.Exit(runTestGrandchildHelper())
	default:
		os.Exit(m.Run())
	}
}

func runTestChildHelper() int {
	// Spawn a grandchild helper process inheriting TCP dial & IPC state dir settings.
	grandOut := os.Getenv(envHelperResultFile) + ".grand.pid"
	cmd := exec.Command(os.Args[0])
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, envHelperMode+"=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, envHelperMode+"=grandchild")
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		return 11
	}
	_ = os.WriteFile(grandOut, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)

	// Connect to observer TCP socket if provided so test detects exact process exit.
	var tcpConn net.Conn
	if addr := os.Getenv(envHelperTCPAddr); addr != "" {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			tcpConn = c
			_, _ = fmt.Fprintf(c, "child:%d\n", os.Getpid())
		}
	}
	defer func() {
		if tcpConn != nil {
			_ = tcpConn.Close()
		}
	}()

	// Optionally test IPC GetUILaunchURL from child process.
	if stateDir := os.Getenv(envHelperStateDir); stateDir != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		c, err := ipc.Dial(ctx, stateDir)
		if err == nil {
			_, gerr := c.GetUILaunchURL(ctx)
			_ = c.Close()
			if resFile := os.Getenv(envHelperResultFile); resFile != "" {
				msg := "ok"
				if gerr != nil {
					msg = gerr.Error()
				}
				_ = os.WriteFile(resFile+".child.ipc", []byte(msg), 0o600)
			}
		}
		cancel()
	}

	// Keep child alive until killed or safety timeout expires.
	time.Sleep(30 * time.Second)
	_ = cmd.Wait()
	return 0
}

func runTestGrandchildHelper() int {
	var tcpConn net.Conn
	if addr := os.Getenv(envHelperTCPAddr); addr != "" {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			tcpConn = c
			_, _ = fmt.Fprintf(c, "grandchild:%d\n", os.Getpid())
		}
	}
	defer func() {
		if tcpConn != nil {
			_ = tcpConn.Close()
		}
	}()

	if stateDir := os.Getenv(envHelperStateDir); stateDir != "" {
		// Wait briefly so parent test has time to register the child PID before grandchild probes.
		time.Sleep(60 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		c, err := ipc.Dial(ctx, stateDir)
		if err == nil {
			_, gerr := c.GetUILaunchURL(ctx)
			_ = c.Close()
			if resFile := os.Getenv(envHelperResultFile); resFile != "" {
				msg := "ok"
				if gerr != nil {
					msg = gerr.Error()
				}
				_ = os.WriteFile(resFile+".grand.ipc", []byte(msg), 0o600)
			}
		}
		cancel()
	}

	time.Sleep(30 * time.Second)
	return 0
}

func startTestDaemon(t *testing.T, opts Options) *Daemon {
	t.Helper()
	if opts.StateDir == "" {
		opts.StateDir = t.TempDir()
	}
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	d, err := New(opts)
	if err != nil {
		t.Fatalf("New daemon: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start daemon: %v", err)
	}
	t.Cleanup(func() {
		_ = d.Close()
	})
	return d
}

func extractTokenFromLaunchURL(t *testing.T, launchURL string) string {
	t.Helper()
	const prefix = "/#token="
	idx := strings.Index(launchURL, prefix)
	if idx < 0 {
		t.Fatalf("launchURL missing %q: %q", prefix, launchURL)
	}
	tok := launchURL[idx+len(prefix):]
	if len(tok) != 43 {
		t.Fatalf("expected 43-char 256-bit base64url token, got len=%d (%q)", len(tok), tok)
	}
	return tok
}

func TestDaemonATK09AntiCSRFAndTokenSecurity(t *testing.T) {
	stateDir := t.TempDir()
	extOrigin := "chrome-extension://abcdefghijklmnopabcdefghijklmnop"

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	// First test default derived origins (empty AllowedOrigins).
	d := startTestDaemon(t, Options{
		Config:   cfg,
		StateDir: stateDir,
	})

	// ATK-09: default token MUST be in-memory only (no control.token on disk).
	tokenPath := filepath.Join(stateDir, "control.token")
	if _, err := os.Stat(tokenPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no control.token on disk by default, stat err = %v", err)
	}

	token := extractTokenFromLaunchURL(t, d.LaunchURL())
	baseURL := d.BaseURL()
	_, port, err := net.SplitHostPort(d.HTTPAddr())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	httpClient := &http.Client{Timeout: 3 * time.Second}
	doReq := func(method, targetURL, hostOverride string, headers map[string]string, body string) *http.Response {
		t.Helper()
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, targetURL, bodyReader)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if hostOverride != "" {
			req.Host = hostOverride
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("Do %s %s: %v", method, targetURL, err)
		}
		return resp
	}

	// 1. Static index page GET /
	resp := doReq(http.MethodGet, baseURL+"/", "", nil, "")
	idxBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(idxBody), "window.location.hash") || !strings.Contains(string(idxBody), "history.replaceState") {
		t.Fatalf("index.html missing fragment extraction / replaceState logic")
	}

	// 2. Host whitelist (DNS rebinding protection) -> 403
	for _, badHost := range []string{
		"evil.example:" + port,
		"127.0.0.1.attacker.com:" + port,
		"127.0.0.1:9999",
		"127.0.0.1",
		"localhost:9999",
	} {
		r := doReq(http.MethodGet, baseURL+"/api/v1/health", badHost, map[string]string{
			"Authorization": "Bearer " + token,
		}, "")
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("Host %q status = %d, want 403", badHost, r.StatusCode)
		}
	}

	// Localhost case-insensitive Host with exact port is allowed.
	rLocalhost := doReq(http.MethodGet, baseURL+"/api/v1/health", "LocalHost:"+port, map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	_ = rLocalhost.Body.Close()
	if rLocalhost.StatusCode != http.StatusOK {
		t.Fatalf("Host LocalHost:%s status = %d, want 200", port, rLocalhost.StatusCode)
	}

	// 3. Origin whitelist -> 403 for null, empty, subdomain spoof, wrong scheme/port
	for _, badOrigin := range []string{
		"null",
		"",
		"http://127.0.0.1.attacker.com:" + port,
		"http://localhost.attacker.com:" + port,
		"https://127.0.0.1:" + port,
		"http://127.0.0.1:9999",
		extOrigin, // not configured in this daemon instance
	} {
		req, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/health", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", badOrigin)
		req.Header.Set("Authorization", "Bearer "+token)
		r, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("Origin %q status = %d, want 403", badOrigin, r.StatusCode)
		}
	}

	// Valid derived Origin succeeds.
	rGoodOrigin := doReq(http.MethodGet, baseURL+"/api/v1/health", "", map[string]string{
		"Origin":        "http://localhost:" + port,
		"Authorization": "Bearer " + token,
	}, "")
	_ = rGoodOrigin.Body.Close()
	if rGoodOrigin.StatusCode != http.StatusOK {
		t.Fatalf("valid Origin status = %d, want 200", rGoodOrigin.StatusCode)
	}

	// 4. no-cors CSRF text/plain without Bearer -> 401 (or 403 with evil Origin)
	rNoCorsNoOrigin := doReq(http.MethodPost, baseURL+"/api/v1/kill", "", map[string]string{
		"Content-Type": "text/plain",
	}, "{}")
	_ = rNoCorsNoOrigin.Body.Close()
	if rNoCorsNoOrigin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no-cors POST without Bearer status = %d, want 401", rNoCorsNoOrigin.StatusCode)
	}
	rNoCorsEvilOrigin := doReq(http.MethodPost, baseURL+"/api/v1/kill", "", map[string]string{
		"Origin":       "https://evil.example",
		"Content-Type": "text/plain",
	}, "{}")
	_ = rNoCorsEvilOrigin.Body.Close()
	if rNoCorsEvilOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("no-cors POST with evil Origin status = %d, want 403", rNoCorsEvilOrigin.StatusCode)
	}

	// 5. Missing/wrong Bearer token & ?token= query bypass -> 401
	for _, tc := range []struct {
		name    string
		url     string
		headers map[string]string
	}{
		{"missing auth", baseURL + "/api/v1/health", nil},
		{"wrong bearer", baseURL + "/api/v1/health", map[string]string{"Authorization": "Bearer wrong-token"}},
		{"basic auth", baseURL + "/api/v1/health", map[string]string{"Authorization": "Basic " + token}},
		{"query token only", baseURL + "/api/v1/health?token=" + token, nil},
		{"query token plus bearer", baseURL + "/api/v1/health?token=" + token, map[string]string{"Authorization": "Bearer " + token}},
	} {
		r := doReq(http.MethodGet, tc.url, "", tc.headers, "")
		_ = r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401", tc.name, r.StatusCode)
		}
	}

	// 6. POST /api/v1/kill with non-JSON Content-Type -> 415 Unsupported Media Type
	for _, badCT := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data"} {
		headers := map[string]string{"Authorization": "Bearer " + token}
		if badCT != "" {
			headers["Content-Type"] = badCT
		}
		r := doReq(http.MethodPost, baseURL+"/api/v1/kill", "", headers, "{}")
		_ = r.Body.Close()
		if r.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("POST kill with Content-Type %q status = %d, want 415", badCT, r.StatusCode)
		}
	}
	if d.IsKilled() {
		t.Fatal("daemon should NOT be killed after rejected CSRF/415 requests")
	}

	// 7. Configured chrome-extension:// exact match allowed.
	cfgExt := config.DefaultConfig()
	cfgExt.Daemon.Listen = "127.0.0.1:0"
	cfgExt.Daemon.AllowedOrigins = []string{extOrigin}
	dExt := startTestDaemon(t, Options{Config: cfgExt})
	extToken := extractTokenFromLaunchURL(t, dExt.LaunchURL())

	rExtOK := doReq(http.MethodGet, dExt.BaseURL()+"/api/v1/health", "", map[string]string{
		"Origin":        extOrigin,
		"Authorization": "Bearer " + extToken,
	}, "")
	_ = rExtOK.Body.Close()
	if rExtOK.StatusCode != http.StatusOK {
		t.Fatalf("allowed chrome-extension origin status = %d, want 200", rExtOK.StatusCode)
	}

	rExtBad := doReq(http.MethodGet, dExt.BaseURL()+"/api/v1/health", "", map[string]string{
		"Origin":        "chrome-extension://otherextensionidotherextensionid",
		"Authorization": "Bearer " + extToken,
	}, "")
	_ = rExtBad.Body.Close()
	if rExtBad.StatusCode != http.StatusForbidden {
		t.Fatalf("unlisted chrome-extension origin status = %d, want 403", rExtBad.StatusCode)
	}
}

func TestDaemonWriteTokenFile(t *testing.T) {
	stateDir := t.TempDir()
	d, err := New(Options{
		StateDir:       stateDir,
		ListenAddr:     "127.0.0.1:0",
		WriteTokenFile: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	tokenPath := filepath.Join(stateDir, "control.token")
	data, err := os.ReadFile(tokenPath)
	if err != nil {
		_ = d.Close()
		t.Fatalf("ReadFile control.token: %v", err)
	}
	expectedToken := extractTokenFromLaunchURL(t, d.LaunchURL())
	if string(data) != expectedToken {
		_ = d.Close()
		t.Fatalf("control.token = %q, want %q", string(data), expectedToken)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(tokenPath)
		if err != nil {
			_ = d.Close()
			t.Fatalf("Stat control.token: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			_ = d.Close()
			t.Fatalf("control.token perm = %#o, want 0600", perm)
		}
	}

	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(tokenPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected control.token removed on Close, stat err = %v", err)
	}
}

func TestDaemonGetUILaunchURLPIDTreeGate(t *testing.T) {
	stateDir := t.TempDir()
	d := startTestDaemon(t, Options{StateDir: stateDir})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Unrelated caller (this test process) must succeed.
	client, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	url, err := client.GetUILaunchURL(ctx)
	if err != nil {
		t.Fatalf("GetUILaunchURL from unrelated caller: %v", err)
	}
	if url != d.LaunchURL() {
		t.Fatalf("GetUILaunchURL = %q, want %q", url, d.LaunchURL())
	}

	// Spawn a child + grandchild process where BOTH call GetUILaunchURL via IPC.
	// Wait: we first register the child after Start() before child/grandchild run IPC,
	// OR simpler: child runs immediately after Start(), let's test direct registration first
	// with a running child + grandchild!
	resPrefix := filepath.Join(t.TempDir(), "res")
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(),
		envHelperMode+"=child",
		envHelperStateDir+"="+stateDir,
		envHelperResultFile+"="+resPrefix,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child helper: %v", err)
	}
	childPID := cmd.Process.Pid
	t.Cleanup(func() {
		_ = KillProcessTree(childPID, 0)
		_ = cmd.Wait()
	})

	// Register ONLY the child PID (not the grandchild PID).
	if _, err := client.RegisterPIDTree(ctx, childPID, 0, "srv-gate", "sess-gate"); err != nil {
		t.Fatalf("RegisterPIDTree: %v", err)
	}

	// Wait for grandchild IPC probe result file (written after 60ms delay inside grandchild).
	grandResPath := resPrefix + ".grand.ipc"
	deadline := time.Now().Add(4 * time.Second)
	var grandMsg string
	for time.Now().Before(deadline) {
		b, rerr := os.ReadFile(grandResPath)
		if rerr == nil && len(b) > 0 {
			grandMsg = string(b)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if grandMsg == "" {
		t.Fatalf("timed out waiting for grandchild IPC result")
	}
	if !strings.Contains(grandMsg, "permission_denied") {
		t.Fatalf("expected grandchild GetUILaunchURL to be denied with permission_denied, got %q", grandMsg)
	}

	// Verify direct child check via IsPIDOrDescendantOf as well (child may have probed before RegisterPIDTree,
	// so verify directly with a fresh child or IsPIDOrDescendantOf).
	roots := map[int]ManagedTree{
		childPID: {PID: childPID},
	}
	if !IsPIDOrDescendantOf(childPID, roots) {
		t.Fatalf("expected IsPIDOrDescendantOf(childPID=%d) == true", childPID)
	}
	grandPIDBytes, err := os.ReadFile(resPrefix + ".grand.pid")
	if err == nil {
		if gpid, perr := strconv.Atoi(strings.TrimSpace(string(grandPIDBytes))); perr == nil && gpid > 0 {
			if !IsPIDOrDescendantOf(gpid, roots) {
				t.Fatalf("expected IsPIDOrDescendantOf(grandPID=%d) == true", gpid)
			}
		}
	}
	if IsPIDOrDescendantOf(os.Getpid(), roots) {
		t.Fatalf("expected test process PID %d not to be in child roots", os.Getpid())
	}
	if IsPIDOrDescendantOf(0, roots) || IsPIDOrDescendantOf(-1, roots) || IsPIDOrDescendantOf(childPID, nil) {
		t.Fatal("expected false for invalid PID or empty roots")
	}

	// Also verify registered current PID is rejected over live IPC, and allowed after UnregisterPIDTree.
	if _, err := client.RegisterPIDTree(ctx, os.Getpid(), 0, "srv-self", "sess-self"); err != nil {
		t.Fatalf("RegisterPIDTree self: %v", err)
	}
	_, err = client.GetUILaunchURL(ctx)
	if !errors.Is(err, ipc.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for registered peer PID, got %v", err)
	}
	if _, err := client.UnregisterPIDTree(ctx, os.Getpid(), "srv-self", "sess-self"); err != nil {
		t.Fatalf("UnregisterPIDTree self: %v", err)
	}
	if _, err := client.GetUILaunchURL(ctx); err != nil {
		t.Fatalf("expected GetUILaunchURL to succeed after unregister, got %v", err)
	}
}

func TestDaemonKillSwitchProcessTreeAndSubscribers(t *testing.T) {
	stateDir := t.TempDir()
	mcpCalled := 0
	mcpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mcpCalled++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	})

	d := startTestDaemon(t, Options{
		StateDir:   stateDir,
		MCPHandler: mcpHandler,
	})
	token := extractTokenFromLaunchURL(t, d.LaunchURL())

	// Verify /mcp/ delegates before kill.
	httpClient := &http.Client{Timeout: 3 * time.Second}
	preMCPResp, err := httpClient.Post(d.BaseURL()+"/mcp/srv-1", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatalf("pre-kill POST /mcp/srv-1: %v", err)
	}
	_ = preMCPResp.Body.Close()
	if preMCPResp.StatusCode != http.StatusOK || mcpCalled != 1 {
		t.Fatalf("pre-kill /mcp/srv-1 status=%d mcpCalled=%d, want 200 and 1", preMCPResp.StatusCode, mcpCalled)
	}

	// Start TCP observer to detect exact OS-level process termination of child and grandchild.
	obsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen observer: %v", err)
	}
	defer func() { _ = obsLn.Close() }()

	type procConn struct {
		role string
		conn net.Conn
	}
	connCh := make(chan procConn, 2)
	go func() {
		for i := 0; i < 2; i++ {
			c, aerr := obsLn.Accept()
			if aerr != nil {
				return
			}
			buf := make([]byte, 64)
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _ := c.Read(buf)
			_ = c.SetReadDeadline(time.Time{})
			connCh <- procConn{role: strings.TrimSpace(string(buf[:n])), conn: c}
		}
	}()

	resPrefix := filepath.Join(t.TempDir(), "kill")
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(),
		envHelperMode+"=child",
		envHelperTCPAddr+"="+obsLn.Addr().String(),
		envHelperResultFile+"="+resPrefix,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child helper: %v", err)
	}
	childPID := cmd.Process.Pid
	t.Cleanup(func() {
		_ = KillProcessTree(childPID, 0)
		_ = cmd.Wait()
	})

	// Wait for both child and grandchild TCP connections to establish.
	var childConn, grandConn net.Conn
	for i := 0; i < 2; i++ {
		select {
		case pc := <-connCh:
			if strings.HasPrefix(pc.role, "child:") {
				childConn = pc.conn
			} else if strings.HasPrefix(pc.role, "grandchild:") {
				grandConn = pc.conn
			} else {
				_ = pc.conn.Close()
				t.Fatalf("unexpected helper greeting %q", pc.role)
			}
		case <-time.After(4 * time.Second):
			t.Fatalf("timed out waiting for child & grandchild TCP connections")
		}
	}
	defer func() {
		if childConn != nil {
			_ = childConn.Close()
		}
		if grandConn != nil {
			_ = grandConn.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	if _, err := client.RegisterPIDTree(ctx, childPID, 0, "srv-1", "sess-1"); err != nil {
		t.Fatalf("RegisterPIDTree: %v", err)
	}

	// Verify /api/v1/health reports active_pid_trees == 1.
	hReq, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/health", nil)
	hReq.Header.Set("Authorization", "Bearer "+token)
	hResp, err := httpClient.Do(hReq)
	if err != nil {
		t.Fatalf("GET health: %v", err)
	}
	var healthBody struct {
		Status         string `json:"status"`
		Killed         bool   `json:"killed"`
		ActivePIDTrees int    `json:"active_pid_trees"`
	}
	if err := json.NewDecoder(hResp.Body).Decode(&healthBody); err != nil {
		_ = hResp.Body.Close()
		t.Fatalf("decode health: %v", err)
	}
	_ = hResp.Body.Close()
	if healthBody.Status != "ok" || healthBody.Killed || healthBody.ActivePIDTrees != 1 {
		t.Fatalf("unexpected health body: %+v", healthBody)
	}

	// Subscribe to kill broadcasts.
	events, errs, err := client.Subscribe(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	// Track exact termination of child and grandchild via socket EOF.
	childDead := make(chan struct{})
	grandDead := make(chan struct{})
	go func() {
		var buf [1]byte
		_, _ = childConn.Read(buf[:])
		close(childDead)
	}()
	go func() {
		var buf [1]byte
		_, _ = grandConn.Read(buf[:])
		close(grandDead)
	}()

	// Trigger kill via HTTP POST /api/v1/kill and measure total kill latency <= 50ms.
	kReq, _ := http.NewRequest(http.MethodPost, d.BaseURL()+"/api/v1/kill", strings.NewReader("{}"))
	kReq.Header.Set("Authorization", "Bearer "+token)
	kReq.Header.Set("Content-Type", "application/json")

	killStart := time.Now()
	kResp, err := httpClient.Do(kReq)
	if err != nil {
		t.Fatalf("POST /api/v1/kill: %v", err)
	}
	var killBody struct {
		Status          string `json:"status"`
		TerminatedTrees int    `json:"terminated_trees"`
	}
	if err := json.NewDecoder(kResp.Body).Decode(&killBody); err != nil {
		_ = kResp.Body.Close()
		t.Fatalf("decode kill response: %v", err)
	}
	_ = kResp.Body.Close()
	if kResp.StatusCode != http.StatusOK || killBody.Status != "killed" || killBody.TerminatedTrees != 1 {
		t.Fatalf("unexpected kill response status=%d body=%+v", kResp.StatusCode, killBody)
	}

	select {
	case <-childDead:
	case <-time.After(2 * time.Second):
		t.Fatal("child process did not terminate")
	}
	select {
	case <-grandDead:
	case <-time.After(2 * time.Second):
		t.Fatal("grandchild process did not terminate")
	}
	killElapsed := time.Since(killStart)
	if killElapsed > 50*time.Millisecond {
		t.Fatalf("process tree termination took %s, expected <= 50ms", killElapsed)
	}

	// Verify IPC subscriber received kill event.
	select {
	case ev, ok := <-events:
		if !ok || ev.Type != ipc.EventTypeEvent || ev.Event != ipc.EventKill {
			t.Fatalf("unexpected subscribe event ok=%v ev=%+v", ok, ev)
		}
	case err := <-errs:
		t.Fatalf("unexpected subscribe error: %v", err)
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for IPC kill event")
	}

	// Verify late-connecting subscriber immediately sees killed state & kill event.
	lateEvents, lateErrs, err := ipc.SubscribeEvents(ctx, stateDir)
	if err != nil {
		t.Fatalf("late SubscribeEvents: %v", err)
	}
	select {
	case ev := <-lateEvents:
		if ev.Event != ipc.EventKill {
			t.Fatalf("expected late kill event, got %+v", ev)
		}
	case err := <-lateErrs:
		t.Fatalf("unexpected late subscribe error: %v", err)
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for late kill event")
	}

	// Verify Ping reports Killed=true.
	pingResp, err := client.Ping(ctx)
	if err != nil {
		t.Fatalf("Ping after kill: %v", err)
	}
	if !pingResp.Killed || pingResp.DaemonPID != os.Getpid() {
		t.Fatalf("unexpected Ping after kill: %+v", pingResp)
	}

	// Verify /mcp/{server_id} returns 403 + JSON-RPC -32014 (ERR_KILL_SWITCH_ACTIVE).
	postMCPResp, err := httpClient.Post(d.BaseURL()+"/mcp/srv-1", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	if err != nil {
		t.Fatalf("post-kill POST /mcp/srv-1: %v", err)
	}
	postMCPBody, _ := io.ReadAll(postMCPResp.Body)
	_ = postMCPResp.Body.Close()
	if postMCPResp.StatusCode != http.StatusForbidden {
		t.Fatalf("post-kill /mcp/srv-1 status = %d, want 403", postMCPResp.StatusCode)
	}
	if mcpCalled != 1 {
		t.Fatalf("expected MCPHandler NOT to be invoked after kill, mcpCalled = %d", mcpCalled)
	}
	var rpcErr struct {
		JSONRPC string `json:"jsonrpc"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(postMCPBody, &rpcErr); err != nil {
		t.Fatalf("unmarshal post-kill /mcp error: %v (%s)", err, string(postMCPBody))
	}
	if rpcErr.Error.Code != protocol.ErrKillSwitchActive {
		t.Fatalf("post-kill /mcp error code = %d, want %d", rpcErr.Error.Code, protocol.ErrKillSwitchActive)
	}
}

func TestDaemonIPCKillAllAndNilMCPHandler(t *testing.T) {
	stateDir := t.TempDir()
	d := startTestDaemon(t, Options{StateDir: stateDir})

	httpClient := &http.Client{Timeout: 3 * time.Second}
	// When MCPHandler is nil and daemon is not killed, /mcp/ returns 404.
	resp, err := httpClient.Post(d.BaseURL()+"/mcp/unknown", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /mcp/unknown: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("nil MCPHandler status = %d, want 404", resp.StatusCode)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	kResp, err := client.KillAll(ctx)
	if err != nil {
		t.Fatalf("KillAll: %v", err)
	}
	if !kResp.OK || !kResp.Killed || kResp.DaemonPID != os.Getpid() {
		t.Fatalf("unexpected KillAll response: %+v", kResp)
	}
	if !d.IsKilled() {
		t.Fatal("expected d.IsKilled() == true after IPC KillAll")
	}

	// After kill, /mcp/ returns 403 -32014 even when MCPHandler is nil.
	postResp, err := httpClient.Post(d.BaseURL()+"/mcp/unknown", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("post-kill POST /mcp/unknown: %v", err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusForbidden {
		t.Fatalf("post-kill /mcp/unknown status = %d, want 403", postResp.StatusCode)
	}
}

func TestDaemonConcurrentSubscribeAndTriggerKill(t *testing.T) {
	const rounds = 8
	const subscribersPerRound = 8

	for round := 0; round < rounds; round++ {
		stateDir := t.TempDir()
		d, err := New(Options{
			StateDir:   stateDir,
			ListenAddr: "127.0.0.1:0",
		})
		if err != nil {
			t.Fatalf("round %d New: %v", round, err)
		}
		startCtx, startCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := d.Start(startCtx); err != nil {
			startCancel()
			t.Fatalf("round %d Start: %v", round, err)
		}
		startCancel()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		startGate := make(chan struct{})
		var wg sync.WaitGroup
		errCh := make(chan error, subscribersPerRound)

		for i := 0; i < subscribersPerRound; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-startGate
				events, errs, serr := ipc.SubscribeEvents(ctx, stateDir)
				if serr != nil {
					errCh <- fmt.Errorf("sub %d SubscribeEvents: %w", idx, serr)
					return
				}
				select {
				case ev, ok := <-events:
					if !ok || ev.Type != ipc.EventTypeEvent || ev.Event != ipc.EventKill {
						errCh <- fmt.Errorf("sub %d unexpected event ok=%v ev=%+v", idx, ok, ev)
					}
				case e := <-errs:
					errCh <- fmt.Errorf("sub %d errCh: %w", idx, e)
				case <-ctx.Done():
					errCh <- fmt.Errorf("sub %d timed out waiting for kill event", idx)
				}
			}(i)
		}

		// Launch concurrent TriggerKill calls racing with subscriber handshakes.
		for k := 0; k < 2; k++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startGate
				time.Sleep(time.Duration(round%3) * time.Millisecond)
				d.TriggerKill("concurrent_race")
			}()
		}

		close(startGate)
		wg.Wait()
		cancel()
		_ = d.Close()
		close(errCh)

		for e := range errCh {
			t.Fatalf("round %d failed: %v", round, e)
		}
	}
}

func TestDaemonPinStoreAdapterAndLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Auto-opened store via Config + StateDir
	stateDir := t.TempDir()
	d, err := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ps := d.PinStore()
	if _, err := ps.List(ctx, ""); err == nil {
		t.Fatal("expected PinStore.List before Start to fail when Store is nil")
	}
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Verify ledger.db was created inside stateDir.
	if _, err := os.Stat(filepath.Join(stateDir, "ledger.db")); err != nil {
		_ = d.Close()
		t.Fatalf("expected ledger.db in stateDir: %v", err)
	}

	// VerifyBatch -> PENDING_TRUST
	res, err := ps.VerifyBatch(ctx, "srv-a", false, []scanner.PinVerifyInput{
		{ToolName: "read_file", PinHash: "hash-1", SchemaSnapshot: `{"name":"read_file"}`},
	})
	if err != nil {
		_ = d.Close()
		t.Fatalf("VerifyBatch initial: %v", err)
	}
	if len(res) != 1 || res[0].Status != scanner.PinStatusPendingTrust || res[0].Drifted {
		_ = d.Close()
		t.Fatalf("unexpected initial VerifyBatch result: %+v", res)
	}

	// Trust non-existent -> scanner.ErrPinNotFound
	if _, err := ps.Trust(ctx, "srv-a", "missing", false); !errors.Is(err, scanner.ErrPinNotFound) {
		_ = d.Close()
		t.Fatalf("expected scanner.ErrPinNotFound, got %v", err)
	}

	// Trust pending -> TRUSTED
	updated, err := ps.Trust(ctx, "srv-a", "read_file", false)
	if err != nil || updated != 1 {
		_ = d.Close()
		t.Fatalf("Trust pending: updated=%d err=%v", updated, err)
	}

	// Drift -> DRIFT_BLOCKED
	res, err = ps.VerifyBatch(ctx, "srv-a", false, []scanner.PinVerifyInput{
		{ToolName: "read_file", PinHash: "hash-2", SchemaSnapshot: `{"name":"read_file","v":2}`},
	})
	if err != nil {
		_ = d.Close()
		t.Fatalf("VerifyBatch drift: %v", err)
	}
	if len(res) != 1 || res[0].Status != scanner.PinStatusDriftBlocked || !res[0].Drifted {
		_ = d.Close()
		t.Fatalf("expected DRIFT_BLOCKED with Drifted=true, got %+v", res)
	}

	// Trust drifted without force -> scanner.ErrDriftBlockedRequiresForce
	if _, err := ps.Trust(ctx, "srv-a", "read_file", false); !errors.Is(err, scanner.ErrDriftBlockedRequiresForce) {
		_ = d.Close()
		t.Fatalf("expected scanner.ErrDriftBlockedRequiresForce, got %v", err)
	}

	// Trust drifted with force -> TRUSTED
	updated, err = ps.Trust(ctx, "srv-a", "read_file", true)
	if err != nil || updated != 1 {
		_ = d.Close()
		t.Fatalf("Trust force: updated=%d err=%v", updated, err)
	}

	listed, err := ps.List(ctx, "srv-a")
	if err != nil || len(listed) != 1 || listed[0].Status != scanner.PinStatusTrusted || listed[0].Drifted {
		_ = d.Close()
		t.Fatalf("unexpected List result: %+v, err=%v", listed, err)
	}

	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// 2. Caller-provided Options.Store must NOT be closed by Daemon.Close().
	customDBPath := filepath.Join(t.TempDir(), "custom.db")
	customStore, err := store.Open(customDBPath, "FULL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = customStore.Close() }()

	dCustom := startTestDaemon(t, Options{
		StateDir:   t.TempDir(),
		ListenAddr: "127.0.0.1:0",
		Store:      customStore,
	})
	if _, err := dCustom.PinStore().VerifyBatch(ctx, "srv-custom", true, []scanner.PinVerifyInput{
		{ToolName: "ping", PinHash: "h1", SchemaSnapshot: `{}`},
	}); err != nil {
		t.Fatalf("custom PinStore VerifyBatch: %v", err)
	}
	if err := dCustom.Close(); err != nil {
		t.Fatalf("dCustom.Close: %v", err)
	}
	// customStore must still be open and usable after dCustom.Close().
	pins, err := customStore.ListToolPins(ctx, "srv-custom")
	if err != nil || len(pins) != 1 {
		t.Fatalf("expected customStore to remain open after daemon close, pins=%+v err=%v", pins, err)
	}
}

func TestDaemonIPCPinOperations(t *testing.T) {
	stateDir := t.TempDir()
	_ = startTestDaemon(t, Options{StateDir: stateDir})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Empty server_id rejected on VerifyToolPins and TrustToolPin.
	if _, err := client.VerifyToolPins(ctx, "", false, []ipc.PinVerifyInput{{ToolName: "t", PinHash: "h"}}); err == nil {
		t.Fatal("expected error for empty server_id on VerifyToolPins")
	} else {
		var rem *ipc.RemoteError
		if !errors.As(err, &rem) || rem.Code != ipc.CodeInvalidRequest {
			t.Fatalf("expected CodeInvalidRequest, got %v", err)
		}
	}
	if _, err := client.TrustToolPin(ctx, "", "t", false); err == nil {
		t.Fatal("expected error for empty server_id on TrustToolPin")
	} else {
		var rem *ipc.RemoteError
		if !errors.As(err, &rem) || rem.Code != ipc.CodeInvalidRequest {
			t.Fatalf("expected CodeInvalidRequest, got %v", err)
		}
	}

	// Empty tool_name in VerifyToolPins item rejected as invalid_request.
	if _, err := client.VerifyToolPins(ctx, "srv-ipc", false, []ipc.PinVerifyInput{{ToolName: "", PinHash: "h"}}); err == nil {
		t.Fatal("expected error for empty tool_name on VerifyToolPins")
	} else {
		var rem *ipc.RemoteError
		if !errors.As(err, &rem) || rem.Code != ipc.CodeInvalidRequest {
			t.Fatalf("expected CodeInvalidRequest for empty tool_name, got %v", err)
		}
	}

	// Trust non-existent -> CodeNotFound.
	if _, err := client.TrustToolPin(ctx, "srv-ipc", "missing", false); err == nil {
		t.Fatal("expected CodeNotFound")
	} else {
		var rem *ipc.RemoteError
		if !errors.As(err, &rem) || rem.Code != ipc.CodeNotFound {
			t.Fatalf("expected CodeNotFound, got %v", err)
		}
	}

	// VerifyBatch TOFU=false -> PENDING_TRUST, TOFU=true on another server -> TRUSTED.
	recs, err := client.VerifyToolPins(ctx, "srv-ipc", false, []ipc.PinVerifyInput{
		{ToolName: "echo", PinHash: "h-echo-1", SchemaSnapshot: `{"name":"echo"}`},
		{ToolName: "stat", PinHash: "h-stat-1", SchemaSnapshot: `{"name":"stat"}`},
	})
	if err != nil {
		t.Fatalf("VerifyToolPins srv-ipc: %v", err)
	}
	if len(recs) != 2 || recs[0].Status != store.PinStatusPendingTrust || recs[1].Status != store.PinStatusPendingTrust {
		t.Fatalf("unexpected recs: %+v", recs)
	}

	if _, err := client.VerifyToolPins(ctx, "srv-tofu", true, []ipc.PinVerifyInput{
		{ToolName: "ping", PinHash: "h-ping-1", SchemaSnapshot: `{"name":"ping"}`},
	}); err != nil {
		t.Fatalf("VerifyToolPins srv-tofu: %v", err)
	}

	// List filtered & unfiltered.
	filtered, err := client.ListToolPins(ctx, "srv-ipc")
	if err != nil || len(filtered) != 2 {
		t.Fatalf("ListToolPins(srv-ipc): len=%d err=%v", len(filtered), err)
	}
	all, err := client.ListToolPins(ctx, "")
	if err != nil || len(all) != 3 {
		t.Fatalf("ListToolPins(all): len=%d err=%v", len(all), err)
	}

	// Trust specific tool without force.
	n, err := client.TrustToolPin(ctx, "srv-ipc", "echo", false)
	if err != nil || n != 1 {
		t.Fatalf("TrustToolPin echo: n=%d err=%v", n, err)
	}

	// Drift echo -> DRIFT_BLOCKED.
	driftedRecs, err := client.VerifyToolPins(ctx, "srv-ipc", false, []ipc.PinVerifyInput{
		{ToolName: "echo", PinHash: "h-echo-2", SchemaSnapshot: `{"name":"echo","changed":true}`},
	})
	if err != nil {
		t.Fatalf("VerifyToolPins drift: %v", err)
	}
	if len(driftedRecs) != 1 || driftedRecs[0].Status != store.PinStatusDriftBlocked || !driftedRecs[0].Drifted {
		t.Fatalf("expected DRIFT_BLOCKED, got %+v", driftedRecs)
	}

	// Trust drifted without force -> CodeConflict.
	if _, err := client.TrustToolPin(ctx, "srv-ipc", "echo", false); err == nil {
		t.Fatal("expected CodeConflict for drifted tool without force")
	} else {
		var rem *ipc.RemoteError
		if !errors.As(err, &rem) || rem.Code != ipc.CodeConflict {
			t.Fatalf("expected CodeConflict, got %v", err)
		}
	}

	// Trust all tools of srv-ipc with force=true promotes both stat (PENDING_TRUST) and echo (DRIFT_BLOCKED).
	n, err = client.TrustToolPin(ctx, "srv-ipc", "", true)
	if err != nil || n != 2 {
		t.Fatalf("TrustToolPin all force: n=%d err=%v", n, err)
	}

	finalList, err := client.ListToolPins(ctx, "srv-ipc")
	if err != nil {
		t.Fatalf("ListToolPins final: %v", err)
	}
	for _, p := range finalList {
		if p.Status != store.PinStatusTrusted || p.Drifted {
			t.Fatalf("expected TRUSTED with Drifted=false, got %+v", p)
		}
	}
}

func TestDaemonHTTPPinsAPIAndSecurity(t *testing.T) {
	stateDir := t.TempDir()
	d := startTestDaemon(t, Options{StateDir: stateDir})
	token := extractTokenFromLaunchURL(t, d.LaunchURL())
	baseURL := d.BaseURL()
	_, port, err := net.SplitHostPort(d.HTTPAddr())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	httpClient := &http.Client{Timeout: 3 * time.Second}
	doReq := func(method, targetURL, hostOverride string, headers map[string]string, body string) (*http.Response, []byte) {
		t.Helper()
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, targetURL, bodyReader)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if hostOverride != "" {
			req.Host = hostOverride
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("Do %s %s: %v", method, targetURL, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, b
	}

	// 1. CSRF & Auth enforcement on /api/v1/pins and /api/v1/pins/{server_id}/{tool_name}/trust
	r, _ := doReq(http.MethodGet, baseURL+"/api/v1/pins", "evil.example:"+port, map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("bad host GET /api/v1/pins status = %d, want 403", r.StatusCode)
	}

	r, _ = doReq(http.MethodPost, baseURL+"/api/v1/pins/srv/tool/trust", "", map[string]string{
		"Origin":        "https://evil.example",
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/json",
	}, "{}")
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("bad origin POST trust status = %d, want 403", r.StatusCode)
	}

	r, _ = doReq(http.MethodGet, baseURL+"/api/v1/pins?token="+token, "", map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("query token GET /api/v1/pins status = %d, want 401", r.StatusCode)
	}

	r, _ = doReq(http.MethodGet, baseURL+"/api/v1/pins", "", nil, "")
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing bearer GET /api/v1/pins status = %d, want 401", r.StatusCode)
	}

	r, _ = doReq(http.MethodPost, baseURL+"/api/v1/pins/srv/tool/trust", "", map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "text/plain",
	}, "{}")
	if r.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain POST trust status = %d, want 415", r.StatusCode)
	}

	// Method checks -> 405
	r, _ = doReq(http.MethodPost, baseURL+"/api/v1/pins", "", map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/json",
	}, "{}")
	if r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/pins status = %d, want 405", r.StatusCode)
	}
	r, _ = doReq(http.MethodGet, baseURL+"/api/v1/pins/srv/tool/trust", "", map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/v1/pins/srv/tool/trust status = %d, want 405", r.StatusCode)
	}

	// 2. Empty list initially -> {"pins": []}
	r, body := doReq(http.MethodGet, baseURL+"/api/v1/pins", "", map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/pins status = %d, want 200 (%s)", r.StatusCode, string(body))
	}
	if !strings.Contains(string(body), `"pins":[]`) {
		t.Fatalf("expected empty JSON array pins:[], got %s", string(body))
	}

	// 3. Invalid paths / invalid JSON bodies -> 404 / 400
	for _, notFoundPath := range []string{
		"/api/v1/pins/srv/trust",
		"/api/v1/pins/srv/tool/other",
		"/api/v1/pins/srv/tool/extra/trust",
	} {
		r, _ = doReq(http.MethodPost, baseURL+notFoundPath, "", map[string]string{
			"Authorization": "Bearer " + token,
			"Content-Type":  "application/json",
		}, "{}")
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("POST %s status = %d, want 404", notFoundPath, r.StatusCode)
		}
	}

	for _, emptySegPath := range []string{
		"/api/v1/pins//tool/trust",
		"/api/v1/pins/srv//trust",
	} {
		r, _ = doReq(http.MethodPost, baseURL+emptySegPath, "", map[string]string{
			"Authorization": "Bearer " + token,
			"Content-Type":  "application/json",
		}, "{}")
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST %s status = %d, want 400", emptySegPath, r.StatusCode)
		}
	}

	for _, badBody := range []string{
		"",
		"{bad",
		"null",
		"[]",
		`{} extra`,
		`{"force":"true"}`,
	} {
		r, _ = doReq(http.MethodPost, baseURL+"/api/v1/pins/srv/tool/trust", "", map[string]string{
			"Authorization": "Bearer " + token,
			"Content-Type":  "application/json",
		}, badBody)
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST trust bad body %q status = %d, want 400", badBody, r.StatusCode)
		}
	}

	// 4. Not found pin -> 404
	r, _ = doReq(http.MethodPost, baseURL+"/api/v1/pins/srv-http/missing/trust", "", map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/json",
	}, "{}")
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("POST trust missing pin status = %d, want 404", r.StatusCode)
	}

	// Seed pins via PinStore
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ps := d.PinStore()
	if _, err := ps.VerifyBatch(ctx, "srv-http", false, []scanner.PinVerifyInput{
		{ToolName: "read_file", PinHash: "h1", SchemaSnapshot: `{"name":"read_file"}`},
		{ToolName: "write_file", PinHash: "h2", SchemaSnapshot: `{"name":"write_file"}`},
	}); err != nil {
		t.Fatalf("VerifyBatch srv-http: %v", err)
	}
	if _, err := ps.VerifyBatch(ctx, "srv-other", true, []scanner.PinVerifyInput{
		{ToolName: "ping", PinHash: "h3", SchemaSnapshot: `{"name":"ping"}`},
	}); err != nil {
		t.Fatalf("VerifyBatch srv-other: %v", err)
	}

	// 5. GET /api/v1/pins and GET /api/v1/pins?server_id=srv-http
	r, body = doReq(http.MethodGet, baseURL+"/api/v1/pins", "", map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/pins status = %d", r.StatusCode)
	}
	var listResp struct {
		Pins []store.ToolPin `json:"pins"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil || len(listResp.Pins) != 3 {
		t.Fatalf("unexpected GET /api/v1/pins body=%s err=%v", string(body), err)
	}

	r, body = doReq(http.MethodGet, baseURL+"/api/v1/pins?server_id=srv-http", "", map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/pins?server_id=srv-http status = %d", r.StatusCode)
	}
	listResp.Pins = nil
	if err := json.Unmarshal(body, &listResp); err != nil || len(listResp.Pins) != 2 {
		t.Fatalf("unexpected filtered GET /api/v1/pins body=%s err=%v", string(body), err)
	}

	// 6. Trust PENDING_TRUST via POST {} -> 200 OK
	r, body = doReq(http.MethodPost, baseURL+"/api/v1/pins/srv-http/read_file/trust", "", map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/json",
	}, "{}")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("POST trust pending status = %d, body=%s", r.StatusCode, string(body))
	}
	var trustResp struct {
		Status   string `json:"status"`
		ServerID string `json:"server_id"`
		ToolName string `json:"tool_name"`
		Updated  int    `json:"updated"`
	}
	if err := json.Unmarshal(body, &trustResp); err != nil {
		t.Fatalf("unmarshal trustResp: %v", err)
	}
	if trustResp.Status != "trusted" || trustResp.ServerID != "srv-http" || trustResp.ToolName != "read_file" || trustResp.Updated != 1 {
		t.Fatalf("unexpected trustResp: %+v", trustResp)
	}

	// Trigger drift on read_file
	if _, err := ps.VerifyBatch(ctx, "srv-http", false, []scanner.PinVerifyInput{
		{ToolName: "read_file", PinHash: "h1-drifted", SchemaSnapshot: `{"name":"read_file","v":2}`},
	}); err != nil {
		t.Fatalf("VerifyBatch drift: %v", err)
	}

	// 7. Trust DRIFT_BLOCKED without force -> 409 Conflict
	r, body = doReq(http.MethodPost, baseURL+"/api/v1/pins/srv-http/read_file/trust", "", map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/json",
	}, `{"force":false}`)
	if r.StatusCode != http.StatusConflict {
		t.Fatalf("POST trust drifted without force status = %d, want 409 (%s)", r.StatusCode, string(body))
	}

	// 8. Trust DRIFT_BLOCKED with force=true -> 200 OK
	r, body = doReq(http.MethodPost, baseURL+"/api/v1/pins/srv-http/read_file/trust", "", map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/json",
	}, `{"force":true}`)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("POST trust drifted with force=true status = %d, want 200 (%s)", r.StatusCode, string(body))
	}
	trustResp = struct {
		Status   string `json:"status"`
		ServerID string `json:"server_id"`
		ToolName string `json:"tool_name"`
		Updated  int    `json:"updated"`
	}{}
	if err := json.Unmarshal(body, &trustResp); err != nil || trustResp.Updated != 1 || trustResp.Status != "trusted" {
		t.Fatalf("unexpected forced trustResp: %+v err=%v", trustResp, err)
	}

	// Confirm read_file is now TRUSTED and not drifted.
	r, body = doReq(http.MethodGet, baseURL+"/api/v1/pins?server_id=srv-http", "", map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET pins after force trust status = %d", r.StatusCode)
	}
	listResp.Pins = nil
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("unmarshal pins: %v", err)
	}
	var foundRead bool
	for _, p := range listResp.Pins {
		if p.ToolName == "read_file" {
			foundRead = true
			if p.Status != store.PinStatusTrusted || p.Drifted || p.PinHash != "h1-drifted" {
				t.Fatalf("expected read_file TRUSTED with new hash, got %+v", p)
			}
		}
	}
	if !foundRead {
		t.Fatal("read_file not found in GET /api/v1/pins")
	}
}
