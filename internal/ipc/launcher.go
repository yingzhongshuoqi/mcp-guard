package ipc

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultEnsureTimeout   = 2000 * time.Millisecond
	DefaultAutoIdleTimeout = "15m"
	lockFileName           = "control.lock"
	daemonLogFileName      = "daemon.log"
)

// EnsureOptions configures singleton daemon discovery and auto-launch behavior.
type EnsureOptions struct {
	StateDir       string
	ConfigPath     string
	WriteTokenFile bool
	DaemonArgs     []string
	Executable     string
	Timeout        time.Duration
}

// EnsureDaemon connects to an active daemon or atomically spawns a singleton daemon
// process under control.lock and waits until it responds to Ping.
func EnsureDaemon(ctx context.Context, opts EnsureOptions) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	stateDir, err := resolveOrDefaultStateDir(opts.StateDir)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultEnsureTimeout
	}

	// Fast path: daemon already running and responsive.
	if client, err := tryDialAndPing(ctx, stateDir); err == nil {
		return client, nil
	}

	if err := EnsureStateDir(stateDir); err != nil {
		return nil, err
	}

	lockPath := filepath.Join(stateDir, lockFileName)
	fl, err := AcquireLock(lockPath)
	if err != nil {
		return nil, fmt.Errorf("acquire daemon lock: %w", err)
	}
	defer func() { _ = fl.Unlock() }()

	// Re-check after acquiring lock in case a peer process just finished starting the daemon.
	if client, err := tryDialAndPing(ctx, stateDir); err == nil {
		return client, nil
	}

	exe := strings.TrimSpace(opts.Executable)
	if exe == "" {
		exe, err = os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolve executable path: %w", err)
		}
		if isGoTestBinary(exe) {
			return nil, fmt.Errorf("%w: refusing to auto-launch daemon from Go test binary %q", ErrUnavailable, exe)
		}
	}

	args := []string{"daemon", "--state-dir", stateDir}
	if cfgPath := strings.TrimSpace(opts.ConfigPath); cfgPath != "" {
		args = append(args, "--config", cfgPath)
	}
	if opts.WriteTokenFile {
		args = append(args, "--write-token-file")
	}
	if !hasFlagArg(opts.DaemonArgs, "--idle-timeout") {
		args = append(args, "--idle-timeout", DefaultAutoIdleTimeout)
	}
	if len(opts.DaemonArgs) > 0 {
		args = append(args, opts.DaemonArgs...)
	}

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	defer func() { _ = devNull.Close() }()

	logPath := filepath.Join(stateDir, daemonLogFileName)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open daemon log %q: %w", logPath, err)
	}
	defer func() { _ = logFile.Close() }()

	cmd := exec.Command(exe, args...)
	cmd.Stdin = devNull
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	configureDetachedCmd(cmd)

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start daemon process %q: %w", exe, err)
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}

	deadline := time.Now().Add(timeout)
	backoff := 10 * time.Millisecond
	var lastErr error

	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		attemptTimeout := 250 * time.Millisecond
		if rem < attemptTimeout {
			attemptTimeout = rem
		}
		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		client, perr := tryDialAndPing(attemptCtx, stateDir)
		cancel()
		if perr == nil {
			return client, nil
		}
		lastErr = perr

		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		sleepDur := backoff
		if rem = time.Until(deadline); rem <= 0 {
			break
		}
		if sleepDur > rem {
			sleepDur = rem
		}

		timer := time.NewTimer(sleepDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}

		backoff *= 2
		if backoff > 200*time.Millisecond {
			backoff = 200 * time.Millisecond
		}
	}

	if lastErr == nil {
		lastErr = ErrTimeout
	}
	return nil, fmt.Errorf("%w: daemon did not become ready within %s: %v", ErrUnavailable, timeout, lastErr)
}

func hasFlagArg(args []string, flag string) bool {
	for _, arg := range args {
		trimmed := strings.TrimSpace(arg)
		if trimmed == flag || strings.HasPrefix(trimmed, flag+"=") {
			return true
		}
	}
	return false
}

func isGoTestBinary(exe string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(exe)))
	return strings.HasSuffix(base, ".test") || strings.HasSuffix(base, ".test.exe")
}

func tryDialAndPing(ctx context.Context, stateDir string) (*Client, error) {
	client, err := Dial(ctx, stateDir)
	if err != nil {
		return nil, err
	}
	if _, err := client.Ping(ctx); err != nil {
		_ = client.Close()
		return nil, err
	}
	return client, nil
}
