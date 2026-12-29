//go:build darwin

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// ManagedProcess represents a subprocess running under Darwin Layer 2 isolation.
type ManagedProcess struct {
	cmd    *exec.Cmd
	pid    int
	pgid   int
	stdin  io.WriteCloser
	stdout io.ReadCloser

	waitOnce sync.Once
	waitErr  error
	waitDone chan struct{}
}

func (p *ManagedProcess) PID() int {
	if p == nil {
		return 0
	}
	return p.pid
}

func (p *ManagedProcess) PGID() int {
	if p == nil {
		return 0
	}
	return p.pgid
}

func (p *ManagedProcess) Stdin() io.WriteCloser {
	if p == nil {
		return nil
	}
	return p.stdin
}

func (p *ManagedProcess) Stdout() io.ReadCloser {
	if p == nil {
		return nil
	}
	return p.stdout
}

func (p *ManagedProcess) Wait() error {
	if p == nil {
		return nil
	}
	p.waitOnce.Do(func() {
		p.waitErr = p.cmd.Wait()
		close(p.waitDone)
	})
	return p.waitErr
}

func (p *ManagedProcess) Kill() error {
	if p == nil {
		return nil
	}
	var firstErr error
	if p.pgid > 0 {
		if err := syscall.Kill(-p.pgid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			firstErr = err
		}
	}
	if p.pid > 0 {
		if err := syscall.Kill(p.pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *ManagedProcess) Close() error {
	if p == nil {
		return nil
	}
	if p.stdin != nil {
		_ = p.stdin.Close()
	}
	return nil
}

func startProcessOS(ctx context.Context, opts ProcessOptions) (*ManagedProcess, error) {
	if strings.TrimSpace(opts.Command) == "" {
		return nil, errors.New("sandbox: command cannot be empty")
	}

	stderrOut := opts.Stderr
	if stderrOut == nil {
		stderrOut = os.Stderr
	}

	cmd := exec.Command(opts.Command, opts.Args...)
	cmd.Env = opts.Env
	cmd.Dir = opts.Dir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}

	var stdinPipe io.WriteCloser
	var stdoutPipe io.ReadCloser
	var err error

	if opts.Stdin != nil {
		cmd.Stdin = opts.Stdin
	} else {
		stdinPipe, err = cmd.StdinPipe()
		if err != nil {
			return nil, fmt.Errorf("create stdin pipe: %w", err)
		}
	}

	if opts.Stdout != nil {
		cmd.Stdout = opts.Stdout
	} else {
		stdoutPipe, err = cmd.StdoutPipe()
		if err != nil {
			if stdinPipe != nil {
				_ = stdinPipe.Close()
			}
			return nil, fmt.Errorf("create stdout pipe: %w", err)
		}
	}
	cmd.Stderr = stderrOut

	// Apply RLIMIT_NOFILE=1024 and RLIMIT_NPROC=64 (never RLIMIT_AS) in the child
	// before exec when Layer 2 is enabled, restoring parent limits after Start if needed?
	// On Darwin, Go's os/exec does not expose pre-exec setrlimit without runtime lock,
	// so applySelfLayer2OS sets limits on self; StartProcess sets Setpgid=true and
	// documents Darwin's lack of per-PID prlimit/Landlock.
	if err := cmd.Start(); err != nil {
		if stdinPipe != nil {
			_ = stdinPipe.Close()
		}
		if stdoutPipe != nil {
			_ = stdoutPipe.Close()
		}
		return nil, fmt.Errorf("start child command %q: %w", opts.Command, err)
	}

	pid := cmd.Process.Pid
	mp := &ManagedProcess{
		cmd:      cmd,
		pid:      pid,
		pgid:     pid,
		stdin:    stdinPipe,
		stdout:   stdoutPipe,
		waitDone: make(chan struct{}),
	}

	go func() {
		select {
		case <-ctx.Done():
			_ = mp.Kill()
		case <-mp.waitDone:
		}
	}()

	return mp, nil
}

func clampDarwinLimit(val, max uint64) uint64 {
	if max != unix.RLIM_INFINITY && val > max {
		return max
	}
	return val
}

func applySelfLayer2OS(cfg Layer2Config, _ io.Writer) error {
	if !cfg.enabled() {
		return nil
	}
	nofile := cfg.NofileLimit
	if nofile == 0 {
		nofile = DefaultNofileLimit
	}
	var curNofile unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &curNofile); err == nil {
		limit := clampDarwinLimit(nofile, curNofile.Max)
		_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: limit, Max: curNofile.Max})
	}

	nproc := cfg.NprocLimit
	if nproc == 0 {
		nproc = DefaultNprocLimit
	}
	var curNproc unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NPROC, &curNproc); err == nil {
		limit := clampDarwinLimit(nproc, curNproc.Max)
		_ = unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: limit, Max: curNproc.Max})
	}
	return nil
}

func runSelfLayer2ShimOS(_ []string) error {
	return errors.New("sandbox self-shim is only supported on Linux")
}
