package testutil

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/daemon"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

var (
	cliBuildOnce sync.Once
	cliBinPath   string
	cliBinDir    string
	cliBuildErr  error
)

// SyncBuffer is a goroutine-safe bytes.Buffer for capturing subprocess stderr in tests.
type SyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write implements io.Writer.
func (b *SyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String returns the current buffer contents safely.
func (b *SyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// FindRepoRoot locates the repository root containing go.mod.
func FindRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("could not find go.mod in ancestor directories")
		}
		dir = parent
	}
}

// BuildCLI compiles ./cmd/wardcage once per test binary into a temporary directory
// and returns the path to the compiled executable.
func BuildCLI(t testing.TB) string {
	t.Helper()
	cliBuildOnce.Do(func() {
		root, err := FindRepoRoot()
		if err != nil {
			cliBuildErr = err
			return
		}
		dir, err := os.MkdirTemp("", "wardcage-test-bin-*")
		if err != nil {
			cliBuildErr = err
			return
		}
		binName := "wardcage"
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		outPath := filepath.Join(dir, binName)

		cmd := exec.Command("go", "build", "-o", outPath, "./cmd/wardcage")
		ConfigureNoWindowCmd(cmd)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Run(); err != nil {
			_ = os.RemoveAll(dir)
			cliBuildErr = fmt.Errorf("go build ./cmd/wardcage failed: %v\n%s", err, out.String())
			return
		}
		cliBinDir = dir
		cliBinPath = outPath
	})
	if cliBuildErr != nil {
		t.Fatalf("BuildCLI: %v", cliBuildErr)
	}
	return cliBinPath
}

// CleanupBuiltCLI removes the temporary directory holding the cached CLI binary.
func CleanupBuiltCLI() {
	if cliBinDir != "" {
		_ = os.RemoveAll(cliBinDir)
		cliBinDir = ""
		cliBinPath = ""
	}
}

// WriteYAMLConfig writes YAML configuration into an isolated t.TempDir() file.
func WriteYAMLConfig(t testing.TB, yamlContent string) string {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "wardcage.yaml")
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("WriteYAMLConfig: %v", err)
	}
	return cfgPath
}

// StartDaemon starts an in-process real Daemon using isolated t.TempDir() state
// and an ephemeral localhost port (unless overridden), cleaning up on test exit.
func StartDaemon(t testing.TB, opts daemon.Options) *daemon.Daemon {
	t.Helper()
	if opts.StateDir == "" {
		opts.StateDir = t.TempDir()
	}
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	d, err := daemon.New(opts)
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("daemon.Start: %v", err)
	}
	t.Cleanup(func() {
		_ = d.Close()
	})
	return d
}

// ExtractTokenFromLaunchURL parses and validates the 256-bit fragment token from a launch URL.
func ExtractTokenFromLaunchURL(t testing.TB, launchURL string) (baseURL, token string) {
	t.Helper()
	const sep = "/#token="
	idx := strings.Index(launchURL, sep)
	if idx < 0 {
		t.Fatalf("launchURL missing %q: %q", sep, launchURL)
	}
	baseURL = launchURL[:idx]
	token = launchURL[idx+len(sep):]
	if len(token) < 32 {
		t.Fatalf("launchURL token too short (%d chars): %q", len(token), launchURL)
	}
	return baseURL, token
}

// StartDaemonCLI starts the compiled `wardcage daemon` binary as an external process,
// waits for IPC readiness, retrieves the UI launch URL (baseURL + token), and returns
// a stop function registered in t.Cleanup.
func StartDaemonCLI(t testing.TB, binPath, cfgPath, stateDir string, extraArgs ...string) (baseURL, token string, stop func()) {
	t.Helper()
	if stateDir == "" {
		stateDir = t.TempDir()
	}
	args := []string{"daemon", "--state-dir", stateDir, "--listen", "127.0.0.1:0"}
	if cfgPath != "" {
		args = append(args, "--config", cfgPath)
	}
	args = append(args, extraArgs...)

	cmd := exec.Command(binPath, args...)
	ConfigureNoWindowCmd(cmd)
	var outBuf, errBuf SyncBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon CLI: %v", err)
	}

	var stopOnce sync.Once
	stop = func() {
		stopOnce.Do(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		})
	}
	t.Cleanup(stop)

	var lastErr error
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		dialCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		c, err := ipc.Dial(dialCtx, stateDir)
		if err == nil {
			_, perr := c.Ping(dialCtx)
			if perr == nil {
				launchURL, uerr := c.GetUILaunchURL(dialCtx)
				_ = c.Close()
				cancel()
				if uerr == nil {
					baseURL, token = ExtractTokenFromLaunchURL(t, launchURL)
					return baseURL, token, stop
				}
				lastErr = fmt.Errorf("GetUILaunchURL: %w", uerr)
			} else {
				_ = c.Close()
				cancel()
				lastErr = fmt.Errorf("Ping: %w", perr)
			}
		} else {
			cancel()
			lastErr = fmt.Errorf("Dial: %w", err)
		}
		time.Sleep(25 * time.Millisecond)
	}

	stop()
	t.Fatalf("daemon CLI did not become ready within 15s (lastErr=%v); stdout=%q stderr=%q", lastErr, outBuf.String(), errBuf.String())
	return "", "", stop
}

// StartProxyCLI starts the compiled `wardcage proxy` binary on 127.0.0.1:0 and
// returns its HTTP base URL and stop function.
func StartProxyCLI(t testing.TB, binPath, cfgPath, stateDir string, extraArgs ...string) (baseURL string, stop func()) {
	t.Helper()
	args := []string{"proxy", "--listen", "127.0.0.1:0"}
	if cfgPath != "" {
		args = append(args, "--config", cfgPath)
	}
	if stateDir != "" {
		args = append(args, "--state-dir", stateDir)
	}
	args = append(args, extraArgs...)

	cmd := exec.Command(binPath, args...)
	ConfigureNoWindowCmd(cmd)
	var outBuf, errBuf SyncBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start proxy CLI: %v", err)
	}

	var stopOnce sync.Once
	stop = func() {
		stopOnce.Do(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		})
	}
	t.Cleanup(stop)

	const prefix = "wardcage proxy listening on "
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		s := errBuf.String()
		if idx := strings.Index(s, prefix); idx >= 0 {
			rest := s[idx+len(prefix):]
			if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
				addr := strings.TrimSpace(rest[:nl])
				return "http://" + addr, stop
			}
		}
		time.Sleep(15 * time.Millisecond)
	}

	stop()
	t.Fatalf("proxy CLI did not start within 15s; stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	return "", stop
}

// WrapSession manages an active `wardcage wrap` CLI subprocess over stdin/stdout pipes.
type WrapSession struct {
	Cmd    *exec.Cmd
	Stdin  io.WriteCloser
	Stdout *bufio.Reader
	Stderr *SyncBuffer

	linesCh   chan string
	readErrCh chan error
	waitOnce  sync.Once
	waitErr   error
}

// StartWrapCLI launches the compiled `wardcage wrap` binary with the specified
// wrap arguments and child environment variables.
func StartWrapCLI(t testing.TB, binPath string, wrapArgs []string, extraEnv []string) *WrapSession {
	t.Helper()
	args := append([]string{"wrap"}, wrapArgs...)
	cmd := exec.Command(binPath, args...)
	ConfigureNoWindowCmd(cmd)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		t.Fatalf("StdoutPipe: %v", err)
	}
	errBuf := &SyncBuffer{}
	cmd.Stderr = errBuf

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdoutPipe.Close()
		t.Fatalf("start wrap CLI: %v", err)
	}

	ws := &WrapSession{
		Cmd:       cmd,
		Stdin:     stdin,
		Stdout:    bufio.NewReaderSize(stdoutPipe, 64*1024),
		Stderr:    errBuf,
		linesCh:   make(chan string, 32),
		readErrCh: make(chan error, 1),
	}

	go func() {
		for {
			line, rerr := ws.Stdout.ReadString('\n')
			if len(line) > 0 {
				ws.linesCh <- strings.TrimRight(line, "\r\n")
			}
			if rerr != nil {
				ws.readErrCh <- rerr
				close(ws.linesCh)
				return
			}
		}
	}()

	t.Cleanup(func() {
		_ = ws.Stdin.Close()
		if ws.Cmd.Process != nil {
			_ = ws.Cmd.Process.Kill()
		}
		_ = ws.Wait()
	})

	return ws
}

// SendLine writes a single JSON-RPC line to `wrap` stdin.
func (w *WrapSession) SendLine(t testing.TB, line string) {
	t.Helper()
	if _, err := io.WriteString(w.Stdin, line+"\n"); err != nil {
		t.Fatalf("WrapSession.SendLine: %v (stderr=%q)", err, w.Stderr.String())
	}
}

// ReadLine waits up to timeout for one newline-delimited frame from `wrap` stdout.
func (w *WrapSession) ReadLine(t testing.TB, timeout time.Duration) string {
	t.Helper()
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case line, ok := <-w.linesCh:
		if !ok {
			var rerr error
			select {
			case rerr = <-w.readErrCh:
			default:
			}
			t.Fatalf("wrap stdout closed unexpectedly (err=%v, stderr=%q)", rerr, w.Stderr.String())
		}
		return line
	case <-timer.C:
		t.Fatalf("timed out after %s waiting for wrap stdout line (stderr=%q)", timeout, w.Stderr.String())
		return ""
	}
}

// ReadEnvelope reads one stdout line and asserts it is a valid JSON-RPC 2.0 frame.
func (w *WrapSession) ReadEnvelope(t testing.TB, timeout time.Duration) (string, protocol.JSONRPCEnvelope) {
	t.Helper()
	line := w.ReadLine(t, timeout)
	var env protocol.JSONRPCEnvelope
	if err := json.Unmarshal([]byte(line), &env); err != nil {
		t.Fatalf("stdout line is NOT valid JSON-RPC (%v): %q", err, line)
	}
	if env.JSONRPC != "2.0" {
		t.Fatalf("stdout line missing jsonrpc=2.0: %q", line)
	}
	return line, env
}

// DrainRemainingLines reads all remaining stdout lines until EOF after stdin closes.
func (w *WrapSession) DrainRemainingLines(timeout time.Duration) []string {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var lines []string
	for {
		select {
		case line, ok := <-w.linesCh:
			if !ok {
				return lines
			}
			lines = append(lines, line)
		case <-timer.C:
			return lines
		}
	}
}

// Wait waits once for the wrap subprocess to exit.
func (w *WrapSession) Wait() error {
	w.waitOnce.Do(func() {
		w.waitErr = w.Cmd.Wait()
	})
	return w.waitErr
}

// CloseAndWait closes stdin, waits for wrap to exit cleanly, and verifies exit code 0.
func (w *WrapSession) CloseAndWait(t testing.TB, timeout time.Duration) {
	t.Helper()
	_ = w.Stdin.Close()
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	done := make(chan error, 1)
	go func() {
		done <- w.Wait()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("wrap exited with error %v (stderr=%q)", err, w.Stderr.String())
		}
	case <-time.After(timeout):
		if w.Cmd.Process != nil {
			_ = w.Cmd.Process.Kill()
		}
		<-done
		t.Fatalf("timed out waiting for wrap exit (stderr=%q)", w.Stderr.String())
	}
}

// KillProcessAndWaitIPCDown kills a detached daemon PID and waits until its IPC endpoint
// stops accepting connections so Windows t.TempDir() cleanup can remove stateDir cleanly.
func KillProcessAndWaitIPCDown(pid int, stateDir string, timeout time.Duration) {
	if pid > 0 {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill()
		}
	}
	if stateDir == "" {
		return
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		c, err := ipc.Dial(ctx, stateDir)
		cancel()
		if err != nil {
			break
		}
		_ = c.Close()
		time.Sleep(20 * time.Millisecond)
	}
	// Allow OS handle reclamation on Windows.
	time.Sleep(40 * time.Millisecond)
}

// AssertJSONRPCErrorCode verifies env carries a JSON-RPC error matching wantCode.
func AssertJSONRPCErrorCode(t testing.TB, env protocol.JSONRPCEnvelope, wantCode int) {
	t.Helper()
	if len(bytes.TrimSpace(env.Error)) == 0 {
		t.Fatalf("expected JSON-RPC error code %d, got result=%s", wantCode, string(env.Result))
	}
	var body struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(env.Error, &body); err != nil {
		t.Fatalf("invalid JSON-RPC error body %s: %v", string(env.Error), err)
	}
	if body.Code != wantCode {
		t.Fatalf("expected JSON-RPC error code %d, got %d (%s)", wantCode, body.Code, body.Message)
	}
}
