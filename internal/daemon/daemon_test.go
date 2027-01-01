package daemon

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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/dockersandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

const (
	envHelperMode       = "WARDCAGE_DAEMON_TEST_HELPER"
	envHelperStateDir   = "WARDCAGE_DAEMON_TEST_STATE_DIR"
	envHelperTCPAddr    = "WARDCAGE_DAEMON_TEST_TCP_ADDR"
	envHelperResultFile = "WARDCAGE_DAEMON_TEST_RESULT_FILE"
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
	configureNoWindowTestCmd(cmd)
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
	configureNoWindowTestCmd(cmd)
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
	configureNoWindowTestCmd(cmd)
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

func readSSEEvent(t *testing.T, r *bufio.Reader, timeout time.Duration) (string, string) {
	t.Helper()
	type sseMsg struct {
		ev   string
		data string
		err  error
	}
	ch := make(chan sseMsg, 1)
	go func() {
		var eventName string
		var dataLines []string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				ch <- sseMsg{err: err}
				return
			}
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				if len(dataLines) > 0 {
					ch <- sseMsg{ev: eventName, data: strings.Join(dataLines, "\n")}
					return
				}
				eventName = ""
				continue
			}
			if strings.HasPrefix(trimmed, ":") {
				continue
			}
			if after, ok := strings.CutPrefix(trimmed, "event:"); ok {
				eventName = strings.TrimSpace(after)
			} else if after, ok := strings.CutPrefix(trimmed, "data:"); ok {
				dataLines = append(dataLines, strings.TrimSpace(after))
			}
		}
	}()

	select {
	case m := <-ch:
		if m.err != nil {
			t.Fatalf("readSSEEvent: %v", m.err)
		}
		return m.ev, m.data
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for SSE event after %s", timeout)
		return "", ""
	}
}

func TestDaemonHITLSSEStreamAndDecisionValidation(t *testing.T) {
	wsRoot := filepath.Join(t.TempDir(), "workspace")
	appDir := filepath.Join(wsRoot, "app")
	subAllowed := filepath.Join(appDir, "src")
	prefixSibling := filepath.Join(wsRoot, "app_secrets")

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Security.AllowedWorkspaceRoots = []string{wsRoot}
	cfg.Servers["fs"] = config.ServerConfig{
		Transport: "stdio",
		AllowTools: []config.AllowToolConfig{
			{
				Name:          "write_file",
				RiskLevel:     "high",
				RequireHitl:   true,
				PathArgFields: []string{"path"},
				PathPrefixes:  []string{appDir},
			},
		},
	}

	dbPath := filepath.Join(t.TempDir(), "ledger.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	d := startTestDaemon(t, Options{
		Config:   cfg,
		StateDir: t.TempDir(),
		Store:    st,
	})
	token := extractTokenFromLaunchURL(t, d.LaunchURL())
	baseURL := d.BaseURL()

	httpClient := &http.Client{Timeout: 5 * time.Second}
	doJSON := func(method, path string, headers map[string]string, body string) (*http.Response, []byte) {
		t.Helper()
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, baseURL+path, reader)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("Do %s %s: %v", method, path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, b
	}

	// 1. Auth & anti-CSRF checks on SSE stream and decision endpoints
	r, _ := doJSON(http.MethodGet, "/api/v1/hitl/stream?token="+token, map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("query token SSE status = %d, want 401", r.StatusCode)
	}
	r, _ = doJSON(http.MethodGet, "/api/v1/hitl/pending", nil, "")
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET /api/v1/hitl/pending status = %d, want 401", r.StatusCode)
	}
	r, _ = doJSON(http.MethodPost, "/api/v1/hitl/missing/decision", map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "text/plain",
	}, `{"decision":"approve_once"}`)
	if r.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain decision status = %d, want 415", r.StatusCode)
	}
	r, _ = doJSON(http.MethodPost, "/api/v1/hitl/missing/decision", map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/json",
	}, `{"decision":"approve_once"}`)
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown id decision status = %d, want 404", r.StatusCode)
	}

	// 2. Open SSE stream with Bearer header
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/api/v1/hitl/stream", nil)
	if err != nil {
		t.Fatalf("NewRequest SSE: %v", err)
	}
	sseReq.Header.Set("Authorization", "Bearer "+token)
	sseClient := &http.Client{}
	sseResp, err := sseClient.Do(sseReq)
	if err != nil {
		t.Fatalf("Do SSE: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d, want 200", sseResp.StatusCode)
	}
	sseReader := bufio.NewReader(sseResp.Body)

	// 3. Submit HITL card -> verify SSE hitl_request & /pending snapshot
	targetFile := filepath.Join(subAllowed, "main.go")
	card1 := ipc.HITLCard{
		ApprovalID:          "hitl_test_1",
		SessionID:           "sess-hitl",
		ServerID:            "fs",
		ToolName:            "write_file",
		RiskLevel:           "high",
		ActiveTaints:        []string{},
		TaintEpoch:          0,
		AllowMultiCallLease: true,
		NormalizedArgs: ipc.HITLNormalizedArgs{
			ResolvedPaths: map[string][]string{"path": {targetFile}},
		},
		SuggestedLeaseScope: map[string][]string{"path": {targetFile}},
	}
	type hitlOut struct {
		resp *ipc.Response
		err  error
	}
	resCh := make(chan hitlOut, 1)
	go func() {
		resp, reqErr := d.RequestHITL(context.Background(), card1, 15)
		resCh <- hitlOut{resp: resp, err: reqErr}
	}()

	evName, evData := readSSEEvent(t, sseReader, 3*time.Second)
	if evName != "hitl_request" {
		t.Fatalf("SSE event = %q, want hitl_request (%s)", evName, evData)
	}
	var streamedCard ipc.HITLCard
	if err := json.Unmarshal([]byte(evData), &streamedCard); err != nil {
		t.Fatalf("unmarshal streamed card: %v", err)
	}
	if streamedCard.ApprovalID != card1.ApprovalID || streamedCard.ToolName != "write_file" {
		t.Fatalf("unexpected streamedCard: %+v", streamedCard)
	}

	r, pendingBody := doJSON(http.MethodGet, "/api/v1/hitl/pending", map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if r.StatusCode != http.StatusOK || !strings.Contains(string(pendingBody), card1.ApprovalID) {
		t.Fatalf("GET /api/v1/hitl/pending status=%d body=%s", r.StatusCode, string(pendingBody))
	}

	// 4. Decision validation errors (400 / 403) MUST leave request pending
	authJSON := map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/json",
	}
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"invalid decision", `{"decision":"allow_all"}`, http.StatusBadRequest},
		{"empty body", ``, http.StatusBadRequest},
		{"duplicate json keys", `{"decision":"deny","decision":"approve_once"}`, http.StatusBadRequest},
		{"duplicate nested lease_scope keys", fmt.Sprintf(`{"decision":"approve_lease","max_calls":2,"lease_scope":{"path":[%q],"path":[%q]}}`, appDir, appDir), http.StatusBadRequest},
		{"unknown json field", `{"decision":"approve_once","extra_unexpected_field":123}`, http.StatusBadRequest},
		{"trailing json token", `{"decision":"approve_once"} {}`, http.StatusBadRequest},
		{"lease zero max_calls", `{"decision":"approve_lease","max_calls":0}`, http.StatusBadRequest},
		{"lease negative ttl", `{"decision":"approve_lease","max_calls":2,"ttl_sec":-1}`, http.StatusBadRequest},
		{"scope escape workspace", fmt.Sprintf(`{"decision":"approve_lease","max_calls":3,"lease_scope":{"path":[%q]}}`, filepath.Join(t.TempDir(), "outside")), http.StatusForbidden},
		{"scope prefix collision", fmt.Sprintf(`{"decision":"approve_lease","max_calls":3,"lease_scope":{"path":[%q]}}`, prefixSibling), http.StatusForbidden},
	} {
		r, b := doJSON(http.MethodPost, "/api/v1/hitl/"+card1.ApprovalID+"/decision", authJSON, tc.body)
		if r.StatusCode != tc.want {
			t.Fatalf("%s: status = %d, want %d (body=%s)", tc.name, r.StatusCode, tc.want, string(b))
		}
	}

	// 5. Untainted approve_lease with max_calls=3 and directory scope (default ttl_sec=0 -> 300)
	r, decBody := doJSON(http.MethodPost, "/api/v1/hitl/"+card1.ApprovalID+"/decision", authJSON,
		fmt.Sprintf(`{"decision":"approve_lease","max_calls":3,"ttl_sec":0,"lease_scope":{"path":[%q]}}`, appDir))
	if r.StatusCode != http.StatusOK {
		t.Fatalf("approve_lease status = %d, want 200 (%s)", r.StatusCode, string(decBody))
	}
	var decResp struct {
		EffectiveDecision string `json:"effective_decision"`
		EffectiveMaxCalls int    `json:"effective_max_calls"`
		LeaseCreated      bool   `json:"lease_created"`
		LeaseID           string `json:"lease_id"`
		RemainingCalls    int    `json:"remaining_calls"`
	}
	if err := json.Unmarshal(decBody, &decResp); err != nil {
		t.Fatalf("unmarshal approve_lease resp: %v", err)
	}
	if decResp.EffectiveDecision != "approve_lease" || decResp.EffectiveMaxCalls != 3 || !decResp.LeaseCreated || decResp.LeaseID == "" || decResp.RemainingCalls != 2 {
		t.Fatalf("unexpected approve_lease response: %+v", decResp)
	}

	// Verify waiter woke up approved
	out := <-resCh
	if out.err != nil || out.resp == nil || !out.resp.Approved || out.resp.Decision != "approve_lease" || out.resp.EffectiveMaxCalls != 3 {
		t.Fatalf("waiter out = %+v, err=%v", out.resp, out.err)
	}

	// Verify SSE hitl_resolved emitted
	evName, evData = readSSEEvent(t, sseReader, 3*time.Second)
	if evName != "hitl_resolved" || !strings.Contains(evData, card1.ApprovalID) {
		t.Fatalf("expected hitl_resolved for %s, got ev=%q data=%s", card1.ApprovalID, evName, evData)
	}

	// Re-submitting decision on already-resolved ID -> 404
	r, _ = doJSON(http.MethodPost, "/api/v1/hitl/"+card1.ApprovalID+"/decision", authJSON, `{"decision":"approve_once"}`)
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("already-resolved decision status = %d, want 404", r.StatusCode)
	}

	// 6. Verify subsequent ConsumeScopedLease works via directory prefix fallback (2 remaining calls),
	// misses prefix-collision sibling, and misses once exhausted.
	ctx := context.Background()
	otherInApp := filepath.Join(appDir, "README.md")
	consumed, lid, rem, err := d.ConsumeScopedLease(ctx, "sess-hitl", "fs", "write_file", "different-exact-hash", map[string][]string{"path": {otherInApp}}, 0)
	if err != nil || !consumed || lid != decResp.LeaseID || rem != 1 {
		t.Fatalf("1st ConsumeScopedLease failed: consumed=%v lid=%q rem=%d err=%v", consumed, lid, rem, err)
	}
	// Prefix-collision sibling MUST miss
	consumed, _, _, err = d.ConsumeScopedLease(ctx, "sess-hitl", "fs", "write_file", "other-hash", map[string][]string{"path": {filepath.Join(prefixSibling, ".env")}}, 0)
	if err != nil || consumed {
		t.Fatalf("prefix-collision path must NOT consume lease: consumed=%v err=%v", consumed, err)
	}
	// 2nd valid consumption -> remaining=0
	consumed, lid, rem, err = d.ConsumeScopedLease(ctx, "sess-hitl", "fs", "write_file", "different-exact-hash", map[string][]string{"path": {otherInApp}}, 0)
	if err != nil || !consumed || lid != decResp.LeaseID || rem != 0 {
		t.Fatalf("2nd ConsumeScopedLease failed: consumed=%v lid=%q rem=%d err=%v", consumed, lid, rem, err)
	}
	// 3rd attempt -> exhausted
	consumed, _, _, err = d.ConsumeScopedLease(ctx, "sess-hitl", "fs", "write_file", "different-exact-hash", map[string][]string{"path": {otherInApp}}, 0)
	if err != nil || consumed {
		t.Fatalf("expected exhausted lease miss: consumed=%v err=%v", consumed, err)
	}

	// 7. Untainted approve_lease with max_calls=1 inserts NO row in scoped_leases
	leasesBefore, err := st.ListScopedLeases(ctx, "sess-hitl")
	if err != nil {
		t.Fatalf("ListScopedLeases: %v", err)
	}
	card2 := card1
	card2.ApprovalID = "hitl_max1"
	resCh2 := make(chan hitlOut, 1)
	go func() {
		resp, reqErr := d.RequestHITL(context.Background(), card2, 15)
		resCh2 <- hitlOut{resp: resp, err: reqErr}
	}()
	_, _ = readSSEEvent(t, sseReader, 3*time.Second) // hitl_request
	r, decBody = doJSON(http.MethodPost, "/api/v1/hitl/"+card2.ApprovalID+"/decision", authJSON, `{"decision":"approve_lease","max_calls":1}`)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("max_calls=1 approve_lease status = %d (%s)", r.StatusCode, string(decBody))
	}
	if !strings.Contains(string(decBody), `"lease_created":false`) {
		t.Fatalf("expected lease_created:false for max_calls=1, got %s", string(decBody))
	}
	out2 := <-resCh2
	if out2.err != nil || !out2.resp.Approved || out2.resp.EffectiveMaxCalls != 1 {
		t.Fatalf("max_calls=1 waiter out=%+v err=%v", out2.resp, out2.err)
	}
	_, _ = readSSEEvent(t, sseReader, 3*time.Second) // hitl_resolved
	leasesAfterMax1, err := st.ListScopedLeases(ctx, "sess-hitl")
	if err != nil {
		t.Fatalf("ListScopedLeases after max1: %v", err)
	}
	if len(leasesAfterMax1) != len(leasesBefore) {
		t.Fatalf("max_calls=1 must insert NO lease row: before=%d after=%d", len(leasesBefore), len(leasesAfterMax1))
	}

	// 8. Tainted clamp: approve_lease with max_calls=5 on tainted card -> clamped_to_single_use: true, NO lease row
	cardTainted := ipc.HITLCard{
		ApprovalID:          "hitl_tainted",
		SessionID:           "sess-tainted",
		ServerID:            "fs",
		ToolName:            "write_file",
		RiskLevel:           "high",
		ActiveTaints:        []string{"TAINT_UNTRUSTED_EXTERNAL"},
		TaintEpoch:          1,
		AllowMultiCallLease: false,
		NormalizedArgs: ipc.HITLNormalizedArgs{
			ResolvedPaths: map[string][]string{"path": {targetFile}},
		},
	}
	resChT := make(chan hitlOut, 1)
	go func() {
		resp, reqErr := d.RequestHITL(context.Background(), cardTainted, 15)
		resChT <- hitlOut{resp: resp, err: reqErr}
	}()
	_, _ = readSSEEvent(t, sseReader, 3*time.Second) // hitl_request
	r, clampBody := doJSON(http.MethodPost, "/api/v1/hitl/"+cardTainted.ApprovalID+"/decision", authJSON, `{"decision":"approve_lease","max_calls":5,"ttl_sec":300}`)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("tainted clamp status = %d (%s)", r.StatusCode, string(clampBody))
	}
	var clampResp struct {
		EffectiveDecision  string `json:"effective_decision"`
		EffectiveMaxCalls  int    `json:"effective_max_calls"`
		LeaseCreated       bool   `json:"lease_created"`
		ClampedToSingleUse bool   `json:"clamped_to_single_use"`
	}
	if err := json.Unmarshal(clampBody, &clampResp); err != nil {
		t.Fatalf("unmarshal clampResp: %v", err)
	}
	if clampResp.EffectiveDecision != "approve_once" || clampResp.EffectiveMaxCalls != 1 || clampResp.LeaseCreated || !clampResp.ClampedToSingleUse {
		t.Fatalf("unexpected tainted clamp response: %+v", clampResp)
	}
	outT := <-resChT
	if outT.err != nil || !outT.resp.Approved || outT.resp.Decision != "approve_once" || outT.resp.EffectiveMaxCalls != 1 {
		t.Fatalf("tainted waiter out=%+v err=%v", outT.resp, outT.err)
	}
	taintedLeases, err := st.ListScopedLeases(ctx, "sess-tainted")
	if err != nil || len(taintedLeases) != 0 {
		t.Fatalf("tainted clamp must create 0 leases, got %d (err=%v)", len(taintedLeases), err)
	}
	_, _ = readSSEEvent(t, sseReader, 3*time.Second) // hitl_resolved

	// 9. Explicit deny decision -> Approved=false, Decision="deny"
	cardDeny := card1
	cardDeny.ApprovalID = "hitl_deny"
	resChDeny := make(chan hitlOut, 1)
	go func() {
		resp, reqErr := d.RequestHITL(context.Background(), cardDeny, 15)
		resChDeny <- hitlOut{resp: resp, err: reqErr}
	}()
	_, _ = readSSEEvent(t, sseReader, 3*time.Second) // hitl_request
	r, denyBody := doJSON(http.MethodPost, "/api/v1/hitl/"+cardDeny.ApprovalID+"/decision", authJSON, `{"decision":"deny"}`)
	if r.StatusCode != http.StatusOK || !strings.Contains(string(denyBody), `"effective_decision":"deny"`) {
		t.Fatalf("deny status=%d body=%s", r.StatusCode, string(denyBody))
	}
	outDeny := <-resChDeny
	if outDeny.err != nil || outDeny.resp == nil || outDeny.resp.Approved || outDeny.resp.Decision != "deny" || outDeny.resp.EffectiveMaxCalls != 0 {
		t.Fatalf("deny waiter out=%+v err=%v", outDeny.resp, outDeny.err)
	}
	_, _ = readSSEEvent(t, sseReader, 3*time.Second) // hitl_resolved

	// 10. Timeout expiration -> Approved=false, Decision="timeout" and removed from pending
	cardTimeout := card1
	cardTimeout.ApprovalID = "hitl_timeout"
	respTO, errTO := d.RequestHITL(context.Background(), cardTimeout, 1)
	if errTO != nil || respTO == nil || respTO.Approved || respTO.Decision != "timeout" || respTO.EffectiveMaxCalls != 0 {
		t.Fatalf("timeout RequestHITL resp=%+v err=%v", respTO, errTO)
	}
	_, _ = readSSEEvent(t, sseReader, 3*time.Second) // hitl_request
	evTO, dataTO := readSSEEvent(t, sseReader, 3*time.Second)
	if evTO != "hitl_resolved" || !strings.Contains(dataTO, `"timeout"`) {
		t.Fatalf("expected timeout hitl_resolved, got ev=%q data=%s", evTO, dataTO)
	}
	r, pendingAfterTO := doJSON(http.MethodGet, "/api/v1/hitl/pending", map[string]string{
		"Authorization": "Bearer " + token,
	}, "")
	if r.StatusCode != http.StatusOK || strings.Contains(string(pendingAfterTO), cardTimeout.ApprovalID) {
		t.Fatalf("timed-out card still in pending: status=%d body=%s", r.StatusCode, string(pendingAfterTO))
	}
}

func TestDaemonHITLKillSwitchAndFastCloseWithActiveSSE(t *testing.T) {
	// 1. TriggerKill immediately wakes pending HITL waiters with Killed=true and revokes active leases.
	dbPath := filepath.Join(t.TempDir(), "kill.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	wsRoot := filepath.Join(t.TempDir(), "workspace")
	stateDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Security.AllowedWorkspaceRoots = []string{wsRoot}

	d := startTestDaemon(t, Options{
		Config:   cfg,
		StateDir: stateDir,
		Store:    st,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Seed an active lease that must be revoked on TriggerKill.
	scopeDesc, scopeHash, err := policy.CanonicalScopeDescriptor(map[string][]string{"path": {wsRoot}})
	if err != nil {
		t.Fatalf("CanonicalScopeDescriptor: %v", err)
	}
	if _, err := st.CreateScopedLease(ctx, store.ScopedLease{
		SessionID:         "sess-kill",
		ServerID:          "fs",
		ToolName:          "write_file",
		ArgScopeHash:      scopeHash,
		ScopeDescJSON:     scopeDesc,
		TaintEpochAtIssue: 0,
		RemainingCalls:    5,
		ExpiresAt:         time.Now().Add(5 * time.Minute).UnixMilli(),
	}); err != nil {
		t.Fatalf("CreateScopedLease: %v", err)
	}

	ipcClient, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial: %v", err)
	}
	defer func() { _ = ipcClient.Close() }()

	type hitlRes struct {
		resp *ipc.Response
		err  error
	}
	waiterCh := make(chan hitlRes, 1)
	go func() {
		resp, reqErr := ipcClient.RequestHITL(ctx, ipc.HITLCard{
			ApprovalID: "hitl_wait_kill",
			SessionID:  "sess-kill",
			ServerID:   "fs",
			ToolName:   "write_file",
			RiskLevel:  "critical",
		}, 30)
		waiterCh <- hitlRes{resp: resp, err: reqErr}
	}()

	// Wait until card appears in PendingCards.
	deadline := time.Now().Add(2 * time.Second)
	for len(d.hitl.PendingCards()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for pending HITL card")
		}
		time.Sleep(5 * time.Millisecond)
	}

	killStart := time.Now()
	d.TriggerKill("emergency_stop")

	select {
	case res := <-waiterCh:
		if res.err != nil || res.resp == nil || res.resp.Approved || !res.resp.Killed || res.resp.Decision != "killed" {
			t.Fatalf("expected killed HITL response, got resp=%+v err=%v", res.resp, res.err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("pending HITL waiter did not wake promptly after TriggerKill")
	}
	if elapsed := time.Since(killStart); elapsed > 200*time.Millisecond {
		t.Fatalf("TriggerKill wake took %s, expected fast wakeup", elapsed)
	}

	leases, err := st.ListScopedLeases(ctx, "sess-kill")
	if err != nil || len(leases) != 1 || leases[0].RemainingCalls != 0 {
		t.Fatalf("expected TriggerKill to revoke remaining_calls=0, got %+v err=%v", leases, err)
	}

	// 2. Fast Daemon.Close() with an active SSE client open (must NOT stall 2s ShutdownTimeout).
	dSSE := startTestDaemon(t, Options{
		StateDir:        t.TempDir(),
		ListenAddr:      "127.0.0.1:0",
		ShutdownTimeout: 2 * time.Second,
	})
	tok := extractTokenFromLaunchURL(t, dSSE.LaunchURL())
	sseReq, _ := http.NewRequest(http.MethodGet, dSSE.BaseURL()+"/api/v1/hitl/stream", nil)
	sseReq.Header.Set("Authorization", "Bearer "+tok)
	sseResp, err := (&http.Client{}).Do(sseReq)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()

	closeStart := time.Now()
	if err := dSSE.Close(); err != nil {
		t.Fatalf("Daemon.Close with active SSE: %v", err)
	}
	if closeElapsed := time.Since(closeStart); closeElapsed > 500*time.Millisecond {
		t.Fatalf("Daemon.Close stalled for %s with active SSE client", closeElapsed)
	}
}

func TestDaemonSessionTaintAndM2IPCRoundtrips(t *testing.T) {
	wsRoot := filepath.Join(t.TempDir(), "workspace")
	dbPath := filepath.Join(t.TempDir(), "m2ipc.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Mock Docker Engine HTTP server for ExecDockerSandbox roundtrip.
	var capturedCreate dockersandbox.DockerCreatePayload
	dockerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			_ = json.NewDecoder(r.Body).Decode(&capturedCreate)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"ctr_m2e_1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/containers/ctr_m2e_1/start":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/containers/ctr_m2e_1/wait":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"StatusCode":0}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/ctr_m2e_1/logs"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("docker ok\n"))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/ctr_m2e_1"):
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer dockerSrv.Close()

	dockerClient, err := dockersandbox.NewClient(dockerSrv.URL)
	if err != nil {
		t.Fatalf("dockersandbox.NewClient: %v", err)
	}
	defer func() { _ = dockerClient.Close() }()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Security.AllowedWorkspaceRoots = []string{wsRoot}
	cfg.Servers["runner"] = config.ServerConfig{
		Transport: "stdio",
		Sandbox: config.SandboxConfig{
			Mode: "docker",
			DockerOptions: config.DockerOptionsConfig{
				Image:     "busybox:latest",
				Network:   "none",
				PidsLimit: 32,
				Memory:    "128m",
			},
		},
	}

	stateDir := t.TempDir()
	d := startTestDaemon(t, Options{
		Config:       cfg,
		StateDir:     stateDir,
		Store:        st,
		DockerRunner: dockersandbox.NewRunner(dockerClient),
	})
	token := extractTokenFromLaunchURL(t, d.LaunchURL())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Seed a lease at taint_epoch=0
	target := filepath.Join(wsRoot, "data.txt")
	scopeDesc, scopeHash, err := policy.CanonicalScopeDescriptor(map[string][]string{"path": {target}})
	if err != nil {
		t.Fatalf("CanonicalScopeDescriptor: %v", err)
	}
	if _, err := st.CreateScopedLease(ctx, store.ScopedLease{
		SessionID:         "sess-taint",
		ServerID:          "fs",
		ToolName:          "write_file",
		ArgScopeHash:      scopeHash,
		ScopeDescJSON:     scopeDesc,
		TaintEpochAtIssue: 0,
		RemainingCalls:    3,
		ExpiresAt:         time.Now().Add(5 * time.Minute).UnixMilli(),
	}); err != nil {
		t.Fatalf("CreateScopedLease: %v", err)
	}

	client, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	// 1. ConsumeScopedLease works at epoch 0
	consumed, _, rem, err := client.ConsumeScopedLease(ctx, "sess-taint", "fs", "write_file", scopeHash, map[string][]string{"path": {target}}, 0)
	if err != nil || !consumed || rem != 2 {
		t.Fatalf("pre-taint ConsumeScopedLease: consumed=%v rem=%d err=%v", consumed, rem, err)
	}

	// 2. SetSessionTaint over IPC increments epoch and blocks lease consumption
	ts, err := client.SetSessionTaint(ctx, "sess-taint", policy.TaintUntrustedExternal, nil, "untrusted\nfetch", false)
	if err != nil || ts.TaintEpoch != 1 || ts.TaintFlags != policy.TaintUntrustedExternal || len(ts.ActiveTaints) != 1 {
		t.Fatalf("SetSessionTaint: ts=%+v err=%v", ts, err)
	}
	if ts.TaintReason != "untrustedfetch" {
		t.Fatalf("expected sanitized taint_reason, got %q", ts.TaintReason)
	}
	gotTS, err := client.GetSessionTaint(ctx, "sess-taint")
	if err != nil || gotTS.TaintEpoch != 1 {
		t.Fatalf("GetSessionTaint: got=%+v err=%v", gotTS, err)
	}
	consumed, _, _, err = client.ConsumeScopedLease(ctx, "sess-taint", "fs", "write_file", scopeHash, map[string][]string{"path": {target}}, 0)
	if err != nil || consumed {
		t.Fatalf("tainted session must NOT consume lease: consumed=%v err=%v", consumed, err)
	}

	// 3. HTTP /api/v1/sessions/{id}/clear-taint requires confirm=true & non-empty reason
	httpClient := &http.Client{Timeout: 3 * time.Second}
	postSession := func(path, body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, d.BaseURL()+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, reqErr := httpClient.Do(req)
		if reqErr != nil {
			t.Fatalf("POST %s: %v", path, reqErr)
		}
		return resp
	}
	rBad := postSession("/api/v1/sessions/sess-taint/clear-taint", `{"reason":"ok","confirm":false}`)
	_ = rBad.Body.Close()
	if rBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("clear-taint without confirm=true status = %d, want 400", rBad.StatusCode)
	}
	rBad2 := postSession("/api/v1/sessions/sess-taint/clear-taint", `{"reason":" ","confirm":true}`)
	_ = rBad2.Body.Close()
	if rBad2.StatusCode != http.StatusBadRequest {
		t.Fatalf("clear-taint with empty reason status = %d, want 400", rBad2.StatusCode)
	}

	rClear := postSession("/api/v1/sessions/sess-taint/clear-taint", `{"reason":"operator reviewed","confirm":true}`)
	var clearedTS ipc.TaintState
	_ = json.NewDecoder(rClear.Body).Decode(&clearedTS)
	_ = rClear.Body.Close()
	if rClear.StatusCode != http.StatusOK || clearedTS.TaintEpoch != 2 || clearedTS.TaintFlags != 0 || len(clearedTS.ActiveTaints) != 0 {
		t.Fatalf("unexpected clear-taint response status=%d ts=%+v", rClear.StatusCode, clearedTS)
	}

	// Pre-taint lease (epoch=0) remains unusable after taint cleared (epoch=2)
	consumed, _, _, err = client.ConsumeScopedLease(ctx, "sess-taint", "fs", "write_file", scopeHash, map[string][]string{"path": {target}}, 0)
	if err != nil || consumed {
		t.Fatalf("pre-taint lease must stay invalid after clear-taint: consumed=%v err=%v", consumed, err)
	}

	// 4. HTTP /api/v1/sessions/{id}/taint sets taint and increments epoch to 3
	rSet := postSession("/api/v1/sessions/sess-taint/taint", `{"active_taints":["TAINT_SENSITIVE_READ"],"reason":"read secret"}`)
	var setTS ipc.TaintState
	_ = json.NewDecoder(rSet.Body).Decode(&setTS)
	_ = rSet.Body.Close()
	if rSet.StatusCode != http.StatusOK || setTS.TaintEpoch != 3 || len(setTS.ActiveTaints) != 1 {
		t.Fatalf("unexpected HTTP set taint response status=%d ts=%+v", rSet.StatusCode, setTS)
	}

	// 5. ExecDockerSandbox over IPC uses server DockerOptions + AllowedWorkspaceRoots
	dockerRes, err := client.ExecDockerSandbox(ctx, "sess-taint", "runner", ipc.DockerExecRequest{
		Command: []string{"echo", "hello"},
	})
	if err != nil {
		t.Fatalf("ExecDockerSandbox: %v", err)
	}
	if dockerRes.ExitCode != 0 || dockerRes.ContainerID != "ctr_m2e_1" || dockerRes.Stdout != "docker ok\n" {
		t.Fatalf("unexpected dockerRes: %+v", dockerRes)
	}
	if capturedCreate.Image != "busybox:latest" || capturedCreate.HostConfig.PidsLimit != 32 || !capturedCreate.HostConfig.ReadonlyRootfs {
		t.Fatalf("unexpected DockerCreatePayload: %+v", capturedCreate)
	}

	// 6. RequestHITL over IPC approve_once roundtrip
	hitlDone := make(chan *ipc.Response, 1)
	go func() {
		resp, _ := client.RequestHITL(ctx, ipc.HITLCard{
			ApprovalID: "hitl_ipc_1",
			SessionID:  "sess-ipc",
			ServerID:   "runner",
			ToolName:   "echo",
			RiskLevel:  "high",
		}, 15)
		hitlDone <- resp
	}()
	deadline := time.Now().Add(2 * time.Second)
	for len(d.hitl.PendingCards()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for hitl_ipc_1")
		}
		time.Sleep(5 * time.Millisecond)
	}
	decReq, _ := http.NewRequest(http.MethodPost, d.BaseURL()+"/api/v1/hitl/hitl_ipc_1/decision", strings.NewReader(`{"decision":"approve_once"}`))
	decReq.Header.Set("Authorization", "Bearer "+token)
	decReq.Header.Set("Content-Type", "application/json")
	decResp, err := httpClient.Do(decReq)
	if err != nil {
		t.Fatalf("POST decision: %v", err)
	}
	_ = decResp.Body.Close()
	if decResp.StatusCode != http.StatusOK {
		t.Fatalf("decision status = %d, want 200", decResp.StatusCode)
	}
	ipcResp := <-hitlDone
	if ipcResp == nil || !ipcResp.Approved || ipcResp.Decision != "approve_once" || ipcResp.EffectiveMaxCalls != 1 {
		t.Fatalf("unexpected IPC RequestHITL resp: %+v", ipcResp)
	}
}

func TestDaemonStaticHTMLAntiASI09Invariants(t *testing.T) {
	d := startTestDaemon(t, Options{StateDir: t.TempDir()})
	resp, err := http.Get(d.BaseURL() + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	html := string(bodyBytes)

	required := []string{
		"window.location.hash",
		"history.replaceState",
		"textContent",
		"fetch(",
		"Authorization",
		"/api/v1/hitl/stream",
		"allow_multi_call_lease",
		"Approve Once",
		"Approve Lease",
		"Deny",
		"Check Health",
		"Trigger Kill Switch",
		"/api/v1/kill",
	}
	for _, want := range required {
		if !strings.Contains(html, want) {
			t.Errorf("static/index.html missing required invariant %q", want)
		}
	}

	forbidden := []string{
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"document.write",
		"EventSource",
		"https://",
		"http://",
	}
	for _, bad := range forbidden {
		if strings.Contains(html, bad) {
			t.Errorf("static/index.html contains forbidden pattern %q", bad)
		}
	}
}

func TestDaemonAdaptivePortAndStrictPort(t *testing.T) {
	// 1. Deterministic StrictPort=true on an ephemeral occupied port always fails fast.
	strictLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen ephemeral for StrictPort: %v", err)
	}
	defer func() { _ = strictLn.Close() }()

	dEphemeralStrict, err := New(Options{
		StateDir:   t.TempDir(),
		ListenAddr: strictLn.Addr().String(),
		StrictPort: true,
	})
	if err != nil {
		t.Fatalf("New ephemeral strict: %v", err)
	}
	if err := dEphemeralStrict.Start(context.Background()); err == nil {
		_ = dEphemeralStrict.Close()
		t.Fatal("expected StrictPort=true on occupied ephemeral port to fail fast")
	}

	// 2. Explicit non-default occupied port fails fast even when StrictPort=false.
	dExplicit, err := New(Options{
		StateDir:   t.TempDir(),
		ListenAddr: strictLn.Addr().String(),
	})
	if err != nil {
		t.Fatalf("New explicit: %v", err)
	}
	if err := dExplicit.Start(context.Background()); err == nil {
		_ = dExplicit.Close()
		t.Fatal("expected explicit occupied non-default port to fail fast")
	}

	// 3. Occupy default port 127.0.0.1:8787 exclusively with brief backoff if another
	//    parallel package test holds it transiently, then verify adaptive fallback + StrictPort.
	var blocker net.Listener
	for attempt := 0; attempt < 40; attempt++ {
		ln, lerr := net.Listen("tcp", config.DefaultListen)
		if lerr == nil {
			blocker = ln
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if blocker == nil {
		t.Skip("skipping DefaultListen 8787 contention assertions: port held externally")
	}
	defer func() { _ = blocker.Close() }()

	d := startTestDaemon(t, Options{
		StateDir:   t.TempDir(),
		ListenAddr: config.DefaultListen,
	})
	_, portStr, err := net.SplitHostPort(d.HTTPAddr())
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", d.HTTPAddr(), err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q): %v", portStr, err)
	}
	if portNum == 8787 {
		t.Fatalf("expected adaptive fallback off occupied 8787, got %d", portNum)
	}
	if portNum < adaptivePortStart || portNum > adaptivePortEnd {
		// Still acceptable if 8788..8807 were all busy (:0 fallback), just ensure valid port.
		if portNum <= 0 {
			t.Fatalf("expected valid bound port, got %d", portNum)
		}
	}

	token := extractTokenFromLaunchURL(t, d.LaunchURL())
	httpClient := &http.Client{Timeout: 3 * time.Second}

	// Origin matching actual bound port succeeds; stale 8787 origin is rejected with 403.
	reqOK, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/health", nil)
	reqOK.Header.Set("Authorization", "Bearer "+token)
	reqOK.Header.Set("Origin", "http://127.0.0.1:"+portStr)
	respOK, err := httpClient.Do(reqOK)
	if err != nil {
		t.Fatalf("GET health with derived origin: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for derived origin, got %d", respOK.StatusCode)
	}

	reqStale, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/health", nil)
	reqStale.Header.Set("Authorization", "Bearer "+token)
	reqStale.Header.Set("Origin", "http://127.0.0.1:8787")
	respStale, err := httpClient.Do(reqStale)
	if err != nil {
		t.Fatalf("GET health with stale origin: %v", err)
	}
	_ = respStale.Body.Close()
	if respStale.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for stale 8787 origin, got %d", respStale.StatusCode)
	}

	// 4. StrictPort=true on our exclusively occupied 8787 fails fast.
	dStrict, err := New(Options{
		StateDir:   t.TempDir(),
		ListenAddr: config.DefaultListen,
		StrictPort: true,
	})
	if err != nil {
		t.Fatalf("New strict: %v", err)
	}
	if err := dStrict.Start(context.Background()); err == nil {
		_ = dStrict.Close()
		t.Fatal("expected StrictPort=true on occupied 8787 to fail fast")
	}
}

func TestDaemonRuntimeJSONAndNoTokenLeak(t *testing.T) {
	stateDir := t.TempDir()
	d, err := New(Options{
		StateDir:    stateDir,
		ListenAddr:  "127.0.0.1:0",
		IdleTimeout: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	rtPath := ipc.RuntimeInfoPath(stateDir)
	raw, err := os.ReadFile(rtPath)
	if err != nil {
		_ = d.Close()
		t.Fatalf("ReadFile runtime.json: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, serr := os.Stat(rtPath); serr == nil && fi.Mode().Perm() != 0o600 {
			_ = d.Close()
			t.Fatalf("runtime.json perm = %#o, want 0600", fi.Mode().Perm())
		}
	}

	token := extractTokenFromLaunchURL(t, d.LaunchURL())
	rawStr := string(raw)
	for _, forbidden := range []string{token, "#token=", "launch_url", `"token"`} {
		if strings.Contains(rawStr, forbidden) {
			_ = d.Close()
			t.Fatalf("runtime.json leaked forbidden substring %q:\n%s", forbidden, rawStr)
		}
	}

	info, err := ipc.ReadRuntimeInfo(stateDir)
	if err != nil {
		_ = d.Close()
		t.Fatalf("ReadRuntimeInfo: %v", err)
	}
	if info.PID != os.Getpid() || info.HTTPAddr != d.HTTPAddr() || info.IPCAddr != d.Addr() || info.IdleTimeout == "" || info.StartedAt == "" {
		_ = d.Close()
		t.Fatalf("unexpected RuntimeInfo: %+v", info)
	}

	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(rtPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected runtime.json removed on Close, got err=%v", err)
	}
}

func TestDaemonIdleTimeoutReferenceCounted(t *testing.T) {
	// 1. Active HTTP request / OnActiveRequestChange keeps daemon alive until released, then auto-exits.
	stateDir := t.TempDir()
	d, err := New(Options{
		StateDir:    stateDir,
		ListenAddr:  "127.0.0.1:0",
		IdleTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = d.Close() }()

	d.OnActiveRequestChange(1)
	if d.ActiveHTTPRequests() != 1 {
		t.Fatalf("ActiveHTTPRequests = %d, want 1", d.ActiveHTTPRequests())
	}

	select {
	case <-d.shutdownCh:
		t.Fatal("daemon exited while activeHTTPRequests == 1")
	case <-time.After(220 * time.Millisecond):
	}

	d.OnActiveRequestChange(-1)
	if d.ActiveHTTPRequests() != 0 {
		t.Fatalf("ActiveHTTPRequests = %d, want 0", d.ActiveHTTPRequests())
	}

	select {
	case <-d.shutdownCh:
	case <-time.After(2 * time.Second):
		t.Fatal("daemon did not auto-exit after activeHTTPRequests dropped to 0")
	}

	// 2. WARDCAGE_DAEMON_IDLE_TIMEOUT env var configures idle timeout when Options.IdleTimeout == 0.
	t.Setenv(envDaemonIdleTimeout, "80ms")
	dEnv, err := New(Options{
		StateDir:   t.TempDir(),
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("New env idle: %v", err)
	}
	if dEnv.IdleTimeout() != 80*time.Millisecond {
		t.Fatalf("IdleTimeout = %s, want 80ms", dEnv.IdleTimeout())
	}
	if err := dEnv.Start(context.Background()); err != nil {
		t.Fatalf("Start env idle: %v", err)
	}
	defer func() { _ = dEnv.Close() }()

	select {
	case <-dEnv.shutdownCh:
	case <-time.After(2 * time.Second):
		t.Fatal("daemon with WARDCAGE_DAEMON_IDLE_TIMEOUT did not auto-exit")
	}
}

func TestDaemonStopAndResumeLifecycle(t *testing.T) {
	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "stop_resume.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	d, err := New(Options{
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Store:      st,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = d.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	// 1. Trigger kill switch, then resume via DaemonResume.
	if _, err := client.KillAll(ctx); err != nil {
		t.Fatalf("KillAll: %v", err)
	}
	if !d.IsKilled() {
		t.Fatal("expected IsKilled == true after KillAll")
	}

	resResp, err := client.DaemonResume(ctx)
	if err != nil {
		t.Fatalf("DaemonResume: %v", err)
	}
	if !resResp.OK || resResp.Killed || d.IsKilled() {
		t.Fatalf("expected DaemonResume to clear killed state, resp=%+v isKilled=%v", resResp, d.IsKilled())
	}

	// Verify synchronous TAINT_CLEARED audit entry recorded for kill_switch_resume.
	var auditBuf bytes.Buffer
	verRes, err := store.ExportAuditJSONL(ctx, st, &auditBuf)
	if err != nil || !verRes.Valid {
		t.Fatalf("ExportAuditJSONL: ver=%+v err=%v", verRes, err)
	}
	if !strings.Contains(auditBuf.String(), store.DecisionTaintCleared) || !strings.Contains(auditBuf.String(), "kill_switch_resume") {
		t.Fatalf("expected TAINT_CLEARED / kill_switch_resume audit entry, got:\n%s", auditBuf.String())
	}

	// 2. Verify HITL broker accepts requests again after DaemonResume (not stuck killed).
	httpClient := &http.Client{Timeout: 3 * time.Second}
	token := extractTokenFromLaunchURL(t, d.LaunchURL())
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, d.BaseURL()+"/api/v1/hitl/stream", nil)
	sseReq.Header.Set("Authorization", "Bearer "+token)
	sseResp, err := (&http.Client{}).Do(sseReq)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	sseReader := bufio.NewReader(sseResp.Body)

	hitlDone := make(chan *ipc.Response, 1)
	go func() {
		r, _ := client.RequestHITL(ctx, ipc.HITLCard{
			ApprovalID: "hitl_after_resume",
			SessionID:  "sess-resume",
			ServerID:   "fs",
			ToolName:   "write_file",
			RiskLevel:  "high",
		}, 10)
		hitlDone <- r
	}()
	_, _ = readSSEEvent(t, sseReader, 2*time.Second)
	decReq, _ := http.NewRequest(http.MethodPost, d.BaseURL()+"/api/v1/hitl/hitl_after_resume/decision", strings.NewReader(`{"decision":"approve_once"}`))
	decReq.Header.Set("Authorization", "Bearer "+token)
	decReq.Header.Set("Content-Type", "application/json")
	decResp, err := httpClient.Do(decReq)
	if err != nil {
		t.Fatalf("POST decision: %v", err)
	}
	_ = decResp.Body.Close()
	if got := <-hitlDone; got == nil || !got.Approved || got.Decision != "approve_once" {
		t.Fatalf("expected HITL approval after DaemonResume, got %+v", got)
	}
	sseCancel()

	// 3. DaemonStop gracefully shuts down without engaging kill switch.
	stopResp, err := client.DaemonStop(ctx)
	if err != nil {
		t.Fatalf("DaemonStop: %v", err)
	}
	if !stopResp.OK || stopResp.DaemonPID != os.Getpid() {
		t.Fatalf("unexpected DaemonStop response: %+v", stopResp)
	}
	select {
	case <-d.shutdownCh:
	case <-time.After(2 * time.Second):
		t.Fatal("daemon did not shut down after DaemonStop")
	}
	select {
	case <-d.closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("daemon did not finish closing after DaemonStop")
	}
	if d.IsKilled() {
		t.Fatal("DaemonStop must NOT set d.killed = true")
	}
	if _, err := os.Stat(ipc.RuntimeInfoPath(stateDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected runtime.json removed after DaemonStop, err=%v", err)
	}
}

func TestDaemonHITLZeroSubscriberAwarenessAndDebounce(t *testing.T) {
	// 1. Headless (CI=1): fails fast with Decision="no_subscriber" and does NOT invoke OpenUICallback.
	t.Setenv("CI", "1")
	var openCalls atomic.Int32
	dHeadless := startTestDaemon(t, Options{
		StateDir:         t.TempDir(),
		NoSubWaitTimeout: 50 * time.Millisecond,
		OpenUICallback: func(string) {
			openCalls.Add(1)
		},
	})
	resp, err := dHeadless.RequestHITL(context.Background(), ipc.HITLCard{
		SessionID: "sess-nosub",
		ServerID:  "fs",
		ToolName:  "delete_file",
		RiskLevel: "critical",
	}, 15)
	if err != nil {
		t.Fatalf("headless RequestHITL: %v", err)
	}
	if resp.Approved || resp.Decision != "no_subscriber" || resp.ApprovalID == "" {
		t.Fatalf("expected no_subscriber with generated approval_id, got %+v", resp)
	}
	if !strings.Contains(resp.Error, "wardcage ui --open") || !strings.Contains(resp.Error, resp.ApprovalID) {
		t.Fatalf("expected actionable guidance with approval_id, got %q", resp.Error)
	}
	if openCalls.Load() != 0 {
		t.Fatalf("expected 0 OpenUICallback calls under CI=1, got %d", openCalls.Load())
	}
	if len(dHeadless.hitl.PendingCards()) != 0 {
		t.Fatalf("expected pending card removed after no_subscriber cancel")
	}

	// 2. Interactive desktop: invokes OpenUICallback once with 5-min debounce.
	t.Setenv("CI", "")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	if runtime.GOOS == "linux" {
		t.Setenv("DISPLAY", ":0")
	}
	autoOpen := true
	var interactiveCalls atomic.Int32
	openedURLCh := make(chan string, 2)
	dInteractive := startTestDaemon(t, Options{
		StateDir:         t.TempDir(),
		NoSubWaitTimeout: 40 * time.Millisecond,
		AutoOpenUIOnHITL: &autoOpen,
		OpenUICallback: func(u string) {
			interactiveCalls.Add(1)
			openedURLCh <- u
		},
	})

	for i := 0; i < 2; i++ {
		r, rerr := dInteractive.RequestHITL(context.Background(), ipc.HITLCard{
			SessionID: "sess-int",
			ServerID:  "fs",
			ToolName:  "write_file",
			RiskLevel: "high",
		}, 15)
		if rerr != nil || r.Decision != "no_subscriber" {
			t.Fatalf("call %d: resp=%+v err=%v", i, r, rerr)
		}
	}
	select {
	case gotURL := <-openedURLCh:
		if gotURL != dInteractive.LaunchURL() {
			t.Fatalf("OpenUICallback URL = %q, want %q", gotURL, dInteractive.LaunchURL())
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for OpenUICallback")
	}
	if interactiveCalls.Load() != 1 {
		t.Fatalf("expected 5-min debounce to limit OpenUICallback to 1 call, got %d", interactiveCalls.Load())
	}

	// 3. If an SSE subscriber connects during the grace window, HITL wait continues and succeeds.
	dConnect := startTestDaemon(t, Options{
		StateDir:         t.TempDir(),
		NoSubWaitTimeout: 120 * time.Millisecond,
		AutoOpenUIOnHITL: &autoOpen,
		OpenUICallback:   func(string) {},
	})
	tok := extractTokenFromLaunchURL(t, dConnect.LaunchURL())

	doneCh := make(chan *ipc.Response, 1)
	go func() {
		r, _ := dConnect.RequestHITL(context.Background(), ipc.HITLCard{
			ApprovalID: "hitl_late_sub",
			SessionID:  "sess-late",
			ServerID:   "fs",
			ToolName:   "write_file",
			RiskLevel:  "high",
		}, 10)
		doneCh <- r
	}()

	time.Sleep(25 * time.Millisecond)
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, dConnect.BaseURL()+"/api/v1/hitl/stream", nil)
	sseReq.Header.Set("Authorization", "Bearer "+tok)
	sseResp, err := (&http.Client{}).Do(sseReq)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	sseReader := bufio.NewReader(sseResp.Body)
	_, _ = readSSEEvent(t, sseReader, 2*time.Second)

	// Wait past the 120ms noSubWait window to confirm it was cancelled when subscriber connected.
	time.Sleep(150 * time.Millisecond)
	decReq, _ := http.NewRequest(http.MethodPost, dConnect.BaseURL()+"/api/v1/hitl/hitl_late_sub/decision", strings.NewReader(`{"decision":"approve_once"}`))
	decReq.Header.Set("Authorization", "Bearer "+tok)
	decReq.Header.Set("Content-Type", "application/json")
	decResp, err := (&http.Client{Timeout: 3 * time.Second}).Do(decReq)
	if err != nil {
		t.Fatalf("POST decision: %v", err)
	}
	_ = decResp.Body.Close()

	got := <-doneCh
	if got == nil || !got.Approved || got.Decision != "approve_once" {
		t.Fatalf("expected late SSE subscriber to allow approval, got %+v", got)
	}
}

func TestDaemonM2C_IPCHITLTaintAndPinTrusted(t *testing.T) {
	wsRoot := filepath.Join(t.TempDir(), "ws")
	targetFile := filepath.Join(wsRoot, "a.txt")
	dbPath := filepath.Join(t.TempDir(), "m2c_ipc.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Security.AllowedWorkspaceRoots = []string{wsRoot}

	stateDir := t.TempDir()
	d := startTestDaemon(t, Options{
		Config:   cfg,
		StateDir: stateDir,
		Store:    st,
	})
	token := extractTokenFromLaunchURL(t, d.LaunchURL())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. 订阅 IPC 事件流（需保留订阅者以避免 no_subscriber，同时测试 EventPinTrusted 广播）。
	subCli, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial sub: %v", err)
	}
	defer func() { _ = subCli.Close() }()
	eventsCh, errCh, err := subCli.Subscribe(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	// 保持一个 SSE 订阅连接以维持 HITL 在线等待。
	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, d.BaseURL()+"/api/v1/hitl/stream", nil)
	sseReq.Header.Set("Authorization", "Bearer "+token)
	sseResp, err := (&http.Client{}).Do(sseReq)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	sseReader := bufio.NewReader(sseResp.Body)

	rpcCli, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial rpc: %v", err)
	}
	defer func() { _ = rpcCli.Close() }()

	// 2. OpListPendingHITL & OpResolveHITL (approve_lease + 消费租约 + approve_once + deny + 污点钳位)。
	card1 := ipc.HITLCard{
		ApprovalID:          "hitl_ipc_lease_1",
		SessionID:           "sess-ipc-hitl",
		ServerID:            "fs",
		ToolName:            "write_file",
		RiskLevel:           "high",
		ActiveTaints:        []string{},
		AllowMultiCallLease: true,
		NormalizedArgs: ipc.HITLNormalizedArgs{
			ResolvedPaths: map[string][]string{"path": {targetFile}},
			ContentSHA256: strings.Repeat("a", 64),
		},
		SuggestedLeaseScope: map[string][]string{"path": {wsRoot}},
	}
	waitCh1 := make(chan *ipc.Response, 1)
	go func() {
		r, _ := d.RequestHITL(ctx, card1, 15)
		waitCh1 <- r
	}()
	_, _ = readSSEEvent(t, sseReader, 2*time.Second)

	pending, err := rpcCli.ListPendingHITL(ctx)
	if err != nil {
		t.Fatalf("ListPendingHITL: %v", err)
	}
	if len(pending) != 1 || pending[0].ApprovalID != card1.ApprovalID {
		t.Fatalf("unexpected pending HITL list: %+v", pending)
	}

	res1, err := rpcCli.ResolveHITL(ctx, card1.ApprovalID, "approve_lease", 2, 120)
	if err != nil {
		t.Fatalf("ResolveHITL approve_lease: %v", err)
	}
	if !res1.Approved || res1.Decision != "approve_lease" || res1.EffectiveMaxCalls != 2 || res1.LeaseID == "" || res1.RemainingCalls != 1 {
		t.Fatalf("unexpected ResolveHITL lease resp: %+v", res1)
	}
	if w1 := <-waitCh1; w1 == nil || !w1.Approved || w1.LeaseID != res1.LeaseID {
		t.Fatalf("unexpected waiter1: %+v", w1)
	}
	_, _ = readSSEEvent(t, sseReader, 2*time.Second)

	consumed, lid, rem, err := rpcCli.ConsumeScopedLease(ctx, "sess-ipc-hitl", "fs", "write_file", "", map[string][]string{"path": {targetFile}}, 0)
	if err != nil || !consumed || lid != res1.LeaseID || rem != 0 {
		t.Fatalf("ConsumeScopedLease after IPC approve_lease: consumed=%v lid=%q rem=%d err=%v", consumed, lid, rem, err)
	}

	// 受污点会话强钳位为单次批准且 OpListTaintedSessions 可查。
	if _, err := rpcCli.SetSessionTaint(ctx, "sess-tainted-1", policy.TaintUntrustedExternal, nil, "external web page", false); err != nil {
		t.Fatalf("SetSessionTaint 1: %v", err)
	}
	select {
	case <-eventsCh:
	case e := <-errCh:
		t.Fatalf("subscribe err: %v", e)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for taint event")
	}

	taintedList, err := rpcCli.ListTaintedSessions(ctx)
	if err != nil {
		t.Fatalf("ListTaintedSessions: %v", err)
	}
	if len(taintedList) != 1 || taintedList[0].SessionID != "sess-tainted-1" || taintedList[0].TaintFlags != policy.TaintUntrustedExternal {
		t.Fatalf("unexpected ListTaintedSessions: %+v", taintedList)
	}

	cardTainted := ipc.HITLCard{
		ApprovalID:   "hitl_ipc_tainted",
		SessionID:    "sess-tainted-1",
		ServerID:     "fs",
		ToolName:     "write_file",
		RiskLevel:    "high",
		ActiveTaints: []string{"TAINT_UNTRUSTED_EXTERNAL"},
		TaintEpoch:   1,
	}
	waitChT := make(chan *ipc.Response, 1)
	go func() {
		r, _ := d.RequestHITL(ctx, cardTainted, 15)
		waitChT <- r
	}()
	_, _ = readSSEEvent(t, sseReader, 2*time.Second)
	resT, err := rpcCli.ResolveHITL(ctx, cardTainted.ApprovalID, "approve_lease", 5, 60)
	if err != nil || !resT.Approved || resT.Decision != "approve_once" || resT.EffectiveMaxCalls != 1 || resT.LeaseID != "" {
		t.Fatalf("expected tainted HITL clamped to approve_once, got resp=%+v err=%v", resT, err)
	}
	_ = <-waitChT
	_, _ = readSSEEvent(t, sseReader, 2*time.Second)

	// deny 决策与审计落盘验证。
	cardDeny := ipc.HITLCard{
		ApprovalID: "hitl_ipc_deny",
		SessionID:  "sess-ipc-deny",
		ServerID:   "fs",
		ToolName:   "delete_file",
		RiskLevel:  "critical",
	}
	waitChD := make(chan *ipc.Response, 1)
	go func() {
		r, _ := d.RequestHITL(ctx, cardDeny, 15)
		waitChD <- r
	}()
	_, _ = readSSEEvent(t, sseReader, 2*time.Second)
	resD, err := rpcCli.ResolveHITL(ctx, cardDeny.ApprovalID, "deny", 0, 0)
	if err != nil || resD.Approved || resD.Decision != "deny" {
		t.Fatalf("expected deny result, got resp=%+v err=%v", resD, err)
	}
	_ = <-waitChD
	_, _ = readSSEEvent(t, sseReader, 2*time.Second)

	// ResolveHITL 不存在的 ID 返回错误。
	if _, err := rpcCli.ResolveHITL(ctx, "hitl_missing", "approve_once", 0, 0); err == nil {
		t.Fatal("expected error resolving non-existent HITL ID")
	}

	// 审计中应包含上面产生的所有 HITL 决策。
	auditResp, err := rpcCli.QueryAudit(ctx, ipc.AuditQueryFilter{Limit: 10})
	if err != nil || len(auditResp.AuditRecords) < 3 {
		t.Fatalf("QueryAudit after HITL: resp=%+v err=%v", auditResp, err)
	}

	// 3. TrustToolPin 触发 ipc.EventPinTrusted 广播（IPC 与 HTTP 两条路径）。
	if _, err := VerifyToolPinsWithMode(ctx, st, "fs", false, "guarded", []ipc.PinVerifyInput{
		{ToolName: "read_file", PinHash: "hash-1", SchemaSnapshot: `{"name":"read_file"}`},
		{ToolName: "write_file", PinHash: "hash-2", SchemaSnapshot: `{"name":"write_file"}`},
	}); err != nil {
		t.Fatalf("seed pins: %v", err)
	}

	updated, err := rpcCli.TrustToolPin(ctx, "fs", "read_file", false)
	if err != nil || updated != 1 {
		t.Fatalf("TrustToolPin IPC: updated=%d err=%v", updated, err)
	}
	select {
	case ev := <-eventsCh:
		if ev.Event != ipc.EventPinTrusted || ev.ServerID != "fs" || ev.ToolName != "read_file" {
			t.Fatalf("unexpected IPC pin_trusted event: %+v", ev)
		}
	case e := <-errCh:
		t.Fatalf("subscribe err: %v", e)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EventPinTrusted from IPC TrustToolPin")
	}

	// HTTP trust 同样触发 EventPinTrusted。
	httpReq, _ := http.NewRequest(http.MethodPost, d.BaseURL()+"/api/v1/pins/fs/write_file/trust", strings.NewReader(`{"force":false}`))
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Content-Type", "application/json")
	httpResp, err := (&http.Client{Timeout: 3 * time.Second}).Do(httpReq)
	if err != nil {
		t.Fatalf("POST HTTP trust: %v", err)
	}
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("POST HTTP trust status = %d", httpResp.StatusCode)
	}
	select {
	case ev := <-eventsCh:
		if ev.Event != ipc.EventPinTrusted || ev.ServerID != "fs" || ev.ToolName != "write_file" {
			t.Fatalf("unexpected HTTP pin_trusted event: %+v", ev)
		}
	case e := <-errCh:
		t.Fatalf("subscribe err: %v", e)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EventPinTrusted from HTTP trust")
	}
}

func TestDaemonM2C_ReloadConfigHTTPAndSIGHUPAndIPv6Host(t *testing.T) {
	dir := t.TempDir()
	wsRoot := filepath.Join(dir, "ws")
	if err := os.MkdirAll(wsRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "wardcage.yaml")
	writeCfg := func(token string, serverTool string, badYAML bool) {
		t.Helper()
		var body string
		if badYAML {
			body = "version: [\n  invalid_yaml"
		} else {
			body = fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  mcp_auth_token: %q
security:
  profile: "strict"
  default_action: "deny"
  allowed_workspace_roots:
    - %q
servers:
  fs:
    transport: "stdio"
    allow_tools:
      - name: %q
        risk_level: "low"
`, token, wsRoot, serverTool)
		}
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}

	writeCfg("tok-v1", "read_file", false)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load initial: %v", err)
	}

	var reloadCallbackMu sync.Mutex
	var reloadCallbackErr error
	var observedTools []string

	stateDir := t.TempDir()
	d := startTestDaemon(t, Options{
		Config:     cfg,
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		OnConfigReload: func(c *config.Config) error {
			reloadCallbackMu.Lock()
			defer reloadCallbackMu.Unlock()
			if reloadCallbackErr != nil {
				return reloadCallbackErr
			}
			observedTools = append(observedTools, c.Servers["fs"].AllowTools[0].Name)
			return nil
		},
	})

	token := extractTokenFromLaunchURL(t, d.LaunchURL())
	origAddr := d.HTTPAddr()
	_, port, err := net.SplitHostPort(origAddr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	// 1. [::1] Host 与 http://[::1]:<port> Origin 放行；错误端口拒绝。
	httpClient := &http.Client{Timeout: 3 * time.Second}
	ipv6Req, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/health", nil)
	ipv6Req.Host = "[::1]:" + port
	ipv6Req.Header.Set("Origin", "http://[::1]:"+port)
	ipv6Req.Header.Set("Authorization", "Bearer "+token)
	ipv6Resp, err := httpClient.Do(ipv6Req)
	if err != nil {
		t.Fatalf("GET with [::1] Host/Origin: %v", err)
	}
	_ = ipv6Resp.Body.Close()
	if ipv6Resp.StatusCode != http.StatusOK {
		t.Fatalf("[::1] Host/Origin status = %d, want 200", ipv6Resp.StatusCode)
	}

	badIPv6Req, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/health", nil)
	badIPv6Req.Host = "[::1]:9999"
	badIPv6Req.Header.Set("Authorization", "Bearer "+token)
	badIPv6Resp, err := httpClient.Do(badIPv6Req)
	if err != nil {
		t.Fatalf("GET with wrong [::1] port: %v", err)
	}
	_ = badIPv6Resp.Body.Close()
	if badIPv6Resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong [::1] port status = %d, want 403", badIPv6Resp.StatusCode)
	}

	// 2. Anti-CSRF 拦截 POST /api/v1/reload。
	for _, tc := range []struct {
		name    string
		method  string
		url     string
		headers map[string]string
		want    int
	}{
		{"wrong method GET", http.MethodGet, d.BaseURL() + "/api/v1/reload", map[string]string{"Authorization": "Bearer " + token}, http.StatusMethodNotAllowed},
		{"bad origin", http.MethodPost, d.BaseURL() + "/api/v1/reload", map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json", "Origin": "https://evil.example"}, http.StatusForbidden},
		{"non-json ct", http.MethodPost, d.BaseURL() + "/api/v1/reload", map[string]string{"Authorization": "Bearer " + token, "Content-Type": "text/plain"}, http.StatusUnsupportedMediaType},
		{"missing bearer", http.MethodPost, d.BaseURL() + "/api/v1/reload", map[string]string{"Content-Type": "application/json"}, http.StatusUnauthorized},
		{"query token", http.MethodPost, d.BaseURL() + "/api/v1/reload?token=" + token, map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json"}, http.StatusUnauthorized},
	} {
		req, _ := http.NewRequest(tc.method, tc.url, strings.NewReader(`{}`))
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		r, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != tc.want {
			t.Fatalf("%s: status = %d, want %d", tc.name, r.StatusCode, tc.want)
		}
	}

	// 3. 订阅 IPC 事件以验证 EventConfigReloaded 广播。
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	subCli, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial sub: %v", err)
	}
	defer func() { _ = subCli.Close() }()
	eventsCh, errCh, err := subCli.Subscribe(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	// 4. 更新配置后通过 POST /api/v1/reload 成功重载。
	writeCfg("tok-v2", "list_dir", false)
	reloadReq, _ := http.NewRequest(http.MethodPost, d.BaseURL()+"/api/v1/reload", strings.NewReader(`{}`))
	reloadReq.Header.Set("Authorization", "Bearer "+token)
	reloadReq.Header.Set("Content-Type", "application/json")
	reloadReq.Header.Set("Origin", "http://[::1]:"+port)
	reloadResp, err := httpClient.Do(reloadReq)
	if err != nil {
		t.Fatalf("POST /api/v1/reload: %v", err)
	}
	reloadBody, _ := io.ReadAll(reloadResp.Body)
	_ = reloadResp.Body.Close()
	if reloadResp.StatusCode != http.StatusOK || !strings.Contains(string(reloadBody), `"reloaded":true`) {
		t.Fatalf("POST /api/v1/reload status=%d body=%s", reloadResp.StatusCode, string(reloadBody))
	}
	select {
	case ev := <-eventsCh:
		if ev.Event != ipc.EventConfigReloaded {
			t.Fatalf("expected config_reloaded event, got %+v", ev)
		}
	case e := <-errCh:
		t.Fatalf("subscribe err: %v", e)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EventConfigReloaded after HTTP reload")
	}
	if d.HTTPAddr() != origAddr {
		t.Fatalf("HTTPAddr changed after reload: got %q, want %q", d.HTTPAddr(), origAddr)
	}
	if gotTok := d.getMCPAuthToken(); gotTok != "tok-v2" {
		t.Fatalf("expected updated mcpAuthToken tok-v2, got %q", gotTok)
	}

	// 5. 写入非法 YAML 触发 POST /api/v1/reload 失败并回滚保留原配置。
	writeCfg("", "", true)
	badReloadReq, _ := http.NewRequest(http.MethodPost, d.BaseURL()+"/api/v1/reload", nil)
	badReloadReq.Header.Set("Authorization", "Bearer "+token)
	badReloadReq.Header.Set("Content-Type", "application/json")
	badReloadResp, err := httpClient.Do(badReloadReq)
	if err != nil {
		t.Fatalf("POST /api/v1/reload bad yaml: %v", err)
	}
	_ = badReloadResp.Body.Close()
	if badReloadResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid config reload, got %d", badReloadResp.StatusCode)
	}
	if gotTok := d.getMCPAuthToken(); gotTok != "tok-v2" {
		t.Fatalf("expected rollback preserving tok-v2, got %q", gotTok)
	}

	// 6. OnConfigReload 回调返回错误时保持原配置不变。
	writeCfg("tok-v3", "search_files", false)
	reloadCallbackMu.Lock()
	reloadCallbackErr = errors.New("proxy reload rejected")
	reloadCallbackMu.Unlock()

	rpcCli, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial rpc: %v", err)
	}
	defer func() { _ = rpcCli.Close() }()
	if _, err := rpcCli.ReloadConfig(ctx); err == nil || !strings.Contains(err.Error(), "proxy reload rejected") {
		t.Fatalf("expected OnConfigReload error over IPC, got %v", err)
	}
	if gotTok := d.getMCPAuthToken(); gotTok != "tok-v2" {
		t.Fatalf("expected rollback preserving tok-v2 after callback err, got %q", gotTok)
	}

	// 7. 恢复回调并通过 IPC OpReloadConfig 成功重载。
	reloadCallbackMu.Lock()
	reloadCallbackErr = nil
	reloadCallbackMu.Unlock()

	ipcReloadResp, err := rpcCli.ReloadConfig(ctx)
	if err != nil || !ipcReloadResp.OK || !ipcReloadResp.Reloaded {
		t.Fatalf("IPC ReloadConfig: resp=%+v err=%v", ipcReloadResp, err)
	}
	select {
	case ev := <-eventsCh:
		if ev.Event != ipc.EventConfigReloaded {
			t.Fatalf("expected config_reloaded event after IPC reload, got %+v", ev)
		}
	case e := <-errCh:
		t.Fatalf("subscribe err: %v", e)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EventConfigReloaded after IPC reload")
	}
	if gotTok := d.getMCPAuthToken(); gotTok != "tok-v3" {
		t.Fatalf("expected updated tok-v3 after IPC reload, got %q", gotTok)
	}

	// 8. Unix 下验证 SIGHUP 触发热加载。
	if runtime.GOOS != "windows" {
		writeCfg("tok-v4", "stat_file", false)
		proc, ferr := os.FindProcess(os.Getpid())
		if ferr != nil {
			t.Fatalf("FindProcess: %v", ferr)
		}
		if serr := proc.Signal(syscall.SIGHUP); serr != nil {
			t.Fatalf("Signal SIGHUP: %v", serr)
		}
		select {
		case ev := <-eventsCh:
			if ev.Event != ipc.EventConfigReloaded {
				t.Fatalf("expected config_reloaded after SIGHUP, got %+v", ev)
			}
		case e := <-errCh:
			t.Fatalf("subscribe err: %v", e)
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for EventConfigReloaded after SIGHUP")
		}
		if gotTok := d.getMCPAuthToken(); gotTok != "tok-v4" {
			t.Fatalf("expected updated tok-v4 after SIGHUP, got %q", gotTok)
		}
	}

	reloadCallbackMu.Lock()
	gotToolCount := len(observedTools)
	reloadCallbackMu.Unlock()
	if gotToolCount < 2 {
		t.Fatalf("expected OnConfigReload invoked at least twice, got %v", observedTools)
	}
}

func TestDaemonM2C_HeadlessHITLWaitEnvAndCLIGuidance(t *testing.T) {
	// 1. 非 CI 且在 SSH 会话下配置 WARDCAGE_HITL_WAIT（duration 字符串）应被尊重，超时后提示含 hitl approve 与 hitl watch。
	t.Setenv("CI", "")
	t.Setenv("SSH_CONNECTION", "10.0.0.2 50000 10.0.0.1 22")
	t.Setenv("SSH_TTY", "/dev/pts/1")
	t.Setenv("WARDCAGE_HITL_WAIT", "250ms")

	dSSH := startTestDaemon(t, Options{
		StateDir: t.TempDir(),
	})

	start := time.Now()
	resp, err := dSSH.RequestHITL(context.Background(), ipc.HITLCard{
		ApprovalID: "hitl_ssh_wait",
		SessionID:  "sess-ssh",
		ServerID:   "fs",
		ToolName:   "delete_file",
		RiskLevel:  "critical",
	}, 10)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RequestHITL SSH: %v", err)
	}
	if resp.Decision != "no_subscriber" || elapsed < 180*time.Millisecond {
		t.Fatalf("expected WARDCAGE_HITL_WAIT >= 250ms no_subscriber, got decision=%q elapsed=%s", resp.Decision, elapsed)
	}
	for _, want := range []string{
		"wardcage hitl approve hitl_ssh_wait",
		"wardcage hitl watch",
		"wardcage ui --open",
	} {
		if !strings.Contains(resp.Error, want) {
			t.Fatalf("expected no_subscriber error to contain %q, got %q", want, resp.Error)
		}
	}

	// 2. WARDCAGE_HITL_WAIT 为正整数秒时也能正确解析并在窗口内通过 CLI/IPC 批准。
	t.Setenv("WARDCAGE_HITL_WAIT", "2")
	stateDirForWait := t.TempDir()
	dWaitApprove := startTestDaemon(t, Options{
		StateDir: stateDirForWait,
	})
	waitResCh := make(chan *ipc.Response, 1)
	go func() {
		r, _ := dWaitApprove.RequestHITL(context.Background(), ipc.HITLCard{
			ApprovalID: "hitl_wait_cli_approve",
			SessionID:  "sess-ssh-ok",
			ServerID:   "fs",
			ToolName:   "write_file",
			RiskLevel:  "high",
		}, 10)
		waitResCh <- r
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := ipc.Dial(ctx, stateDirForWait)
	if err != nil {
		t.Fatalf("ipc.Dial: %v", err)
	}
	defer func() { _ = cli.Close() }()

	deadline := time.Now().Add(1500 * time.Millisecond)
	approved := false
	for time.Now().Before(deadline) {
		cards, _ := cli.ListPendingHITL(ctx)
		if len(cards) == 1 && cards[0].ApprovalID == "hitl_wait_cli_approve" {
			ares, aerr := cli.ResolveHITL(ctx, "hitl_wait_cli_approve", "approve_once", 0, 0)
			if aerr != nil || !ares.Approved {
				t.Fatalf("ResolveHITL during WARDCAGE_HITL_WAIT failed: resp=%+v err=%v", ares, aerr)
			}
			approved = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !approved {
		t.Fatal("failed to see and approve pending HITL during WARDCAGE_HITL_WAIT=2 window")
	}
	if got := <-waitResCh; got == nil || !got.Approved || got.Decision != "approve_once" {
		t.Fatalf("expected approved waiter under WARDCAGE_HITL_WAIT, got %+v", got)
	}

	// 3. CI=1 时即使设置 WARDCAGE_HITL_WAIT=10s 也不等待长时间（使用默认快速失败）。
	t.Setenv("CI", "1")
	t.Setenv("WARDCAGE_HITL_WAIT", "10s")
	dCI := startTestDaemon(t, Options{
		StateDir: t.TempDir(),
	})
	ciStart := time.Now()
	ciResp, err := dCI.RequestHITL(context.Background(), ipc.HITLCard{
		ApprovalID: "hitl_ci_fast",
		SessionID:  "sess-ci",
		ServerID:   "fs",
		ToolName:   "delete_file",
		RiskLevel:  "critical",
	}, 10)
	if err != nil || ciResp.Decision != "no_subscriber" || time.Since(ciStart) > 3*time.Second {
		t.Fatalf("expected CI=1 to ignore WARDCAGE_HITL_WAIT=10s, got resp=%+v elapsed=%s err=%v", ciResp, time.Since(ciStart), err)
	}
}

func TestDaemonM2C_ConvergeYAMLNodePreservesComments(t *testing.T) {
	origYAML := `# WardCage managed policy header comment
version: 1

# Security section comment
security:
  profile: guarded # keep inline profile comment
  default_action: allow # keep default action comment
  allowed_workspace_roots:
    - /tmp/ws # workspace comment

# Servers section comment
servers:
  # Filesystem server comment
  filesystem:
    transport: stdio # stdio inline comment
    trust_on_first_use: true # tofu inline comment
    allow_tools:
      - name: read_file # existing read_file comment
        risk_level: low
`
	cfg, err := config.Load(func() string {
		p := filepath.Join(t.TempDir(), "managed.yaml")
		if werr := os.WriteFile(p, []byte(origYAML), 0o600); werr != nil {
			t.Fatal(werr)
		}
		return p
	}())
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}

	convergeConfigWithSuggestions(cfg, []store.SuggestedServerPolicy{
		{
			ServerID:   "filesystem",
			ServerKind: store.ServerKindLocalResource,
			Tools: []store.SuggestedToolPolicy{
				{
					Name:          "read_file",
					RiskLevel:     "low",
					PathArgFields: []string{"path"},
					PathPrefixes:  []string{"/tmp/ws"},
				},
				{
					Name:        "write_file",
					RiskLevel:   "high",
					RequireHitl: true,
				},
			},
		},
	}, "")

	updatedBytes, err := marshalConfigWithLeadingComments([]byte(origYAML), cfg)
	if err != nil {
		t.Fatalf("marshalConfigWithLeadingComments: %v", err)
	}
	updatedStr := string(updatedBytes)
	for _, wantComment := range []string{
		"# WardCage managed policy header comment",
		"# Security section comment",
		"# keep inline profile comment",
		"# keep default action comment",
		"# workspace comment",
		"# Servers section comment",
		"# Filesystem server comment",
		"# stdio inline comment",
		"# tofu inline comment",
		"# existing read_file comment",
	} {
		if !strings.Contains(updatedStr, wantComment) {
			t.Fatalf("lost YAML comment %q in converged output:\n%s", wantComment, updatedStr)
		}
	}

	// 验证更新后的 YAML 可被 config.Load 正确解析且收敛字段已生效。
	outPath := filepath.Join(t.TempDir(), "out.yaml")
	if err := os.WriteFile(outPath, updatedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := config.Load(outPath)
	if err != nil {
		t.Fatalf("config.Load converged YAML: %v\n%s", err, updatedStr)
	}
	if reloaded.EffectiveProfile() != "strict" || reloaded.Servers["filesystem"].TrustOnFirstUse {
		t.Fatalf("unexpected converged settings: profile=%q tofu=%v", reloaded.EffectiveProfile(), reloaded.Servers["filesystem"].TrustOnFirstUse)
	}
	if len(reloaded.Servers["filesystem"].AllowTools) != 2 {
		t.Fatalf("expected 2 allow_tools, got %+v", reloaded.Servers["filesystem"].AllowTools)
	}
}

func TestDaemonM2C_ConcurrentReloadOriginAndAutoOpenRace(t *testing.T) {
	dir := t.TempDir()
	wsRoot := filepath.Join(dir, "ws")
	if err := os.MkdirAll(wsRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "wardcage.yaml")
	writeVariant := func(i int) {
		autoOpen := i%2 == 0
		origin := fmt.Sprintf("http://127.0.0.1:%d", 19000+(i%3))
		body := fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  auto_open_ui_on_hitl: %t
  hitl_no_sub_fail_fast_ms: %d
  allowed_origins:
    - %q
security:
  profile: "strict"
  default_action: "deny"
  allowed_workspace_roots:
    - %q
servers:
  fs:
    transport: "stdio"
    allow_tools:
      - name: "read_file"
        risk_level: "low"
`, autoOpen, 100+(i%5)*10, origin, wsRoot)
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeVariant(0)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}

	d := startTestDaemon(t, Options{
		Config:     cfg,
		ConfigPath: cfgPath,
		StateDir:   t.TempDir(),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	stopCh := make(chan struct{})

	// 并发读者：isAllowedOrigin + shouldAutoOpenUIOnHITL + effectiveNoSubWaitTimeout + LaunchURL/BaseURL
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for {
				select {
				case <-stopCh:
					return
				default:
					_ = d.isAllowedOrigin(fmt.Sprintf("http://127.0.0.1:%d", 19000+(id%3)))
					_ = d.shouldAutoOpenUIOnHITL()
					_ = d.effectiveNoSubWaitTimeout(10)
					_ = d.getConfig()
					_ = d.BaseURL()
					_ = d.LaunchURL()
				}
			}
		}(g)
	}

	// 并发 ReloadConfig 写者
	for i := 1; i <= 15; i++ {
		writeVariant(i)
		if err := d.ReloadConfig(ctx); err != nil {
			close(stopCh)
			wg.Wait()
			t.Fatalf("ReloadConfig iter %d: %v", i, err)
		}
	}

	close(stopCh)
	wg.Wait()
}

func TestDaemonM2C_IPv6LaunchURLAndBaseURL(t *testing.T) {
	probeLn, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback [::1] unavailable in this environment: %v", err)
	}
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		if c, aerr := probeLn.Accept(); aerr == nil {
			_ = c.Close()
		}
	}()
	probeConn, dialErr := net.DialTimeout("tcp", probeLn.Addr().String(), time.Second)
	ipv6Dialable := dialErr == nil
	if probeConn != nil {
		_ = probeConn.Close()
	}
	_ = probeLn.Close()
	<-acceptDone

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "[::1]:0"
	d := startTestDaemon(t, Options{
		Config:     cfg,
		StateDir:   t.TempDir(),
		ListenAddr: "[::1]:0",
	})

	_, port, err := net.SplitHostPort(d.HTTPAddr())
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", d.HTTPAddr(), err)
	}

	wantBase := "http://[::1]:" + port
	if got := d.BaseURL(); got != wantBase {
		t.Fatalf("BaseURL() = %q, want %q", got, wantBase)
	}
	launch := d.LaunchURL()
	if !strings.HasPrefix(launch, wantBase+"/#token=") {
		t.Fatalf("LaunchURL() = %q, want prefix %q", launch, wantBase+"/#token=")
	}
	token := extractTokenFromLaunchURL(t, launch)

	if !ipv6Dialable {
		t.Logf("skipping HTTP client request to [::1] (outbound loopback dial blocked by host policy: %v)", dialErr)
		return
	}

	req, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", wantBase)
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET %s/api/v1/health: %v", d.BaseURL(), err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET health over [::1] status = %d, want 200", resp.StatusCode)
	}
}
