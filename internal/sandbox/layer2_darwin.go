//go:build darwin

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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

// Terminate 向子进程组发送 SIGTERM 实现温和退出，兼容既有 Kill() 强制终止接口。
func (p *ManagedProcess) Terminate() error {
	if p == nil {
		return nil
	}
	var firstErr error
	if p.pgid > 0 {
		if err := syscall.Kill(-p.pgid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
			firstErr = err
		}
	}
	if p.pid > 0 {
		if err := syscall.Kill(p.pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) && firstErr == nil {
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

type darwinLockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *darwinLockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func closeDarwinPair(a, b *os.File) {
	if a != nil {
		_ = a.Close()
	}
	if b != nil {
		_ = b.Close()
	}
}

func startProcessOS(ctx context.Context, opts ProcessOptions) (*ManagedProcess, error) {
	if strings.TrimSpace(opts.Command) == "" {
		return nil, errors.New("sandbox: command cannot be empty")
	}

	stderrOut := opts.Stderr
	if stderrOut == nil {
		stderrOut = os.Stderr
	} else if stderrOut != os.Stderr && stderrOut != os.Stdout {
		stderrOut = &darwinLockedWriter{w: stderrOut}
	}

	var (
		cmd   *exec.Cmd
		shimR *os.File
		shimW *os.File
	)

	useShim := !IsTestBinary() && opts.Layer2.enabled()
	if useShim {
		exePath, err := os.Executable()
		if err != nil {
			if opts.Layer2.RequireDirIsolation {
				return nil, fmt.Errorf("sandbox: os.Executable required for Darwin isolation: %w", err)
			}
			fmt.Fprintf(stderrOut, "wardcage sandbox: os.Executable failed (%v); falling back to direct Darwin spawn\n", err)
			useShim = false
		} else {
			r, w, perr := os.Pipe()
			if perr != nil {
				return nil, fmt.Errorf("create shim config pipe: %w", perr)
			}
			shimR = r
			shimW = w
			// Pass target unmodified so runSelfLayer2ShimOS performs the single sandbox-exec wrap.
			shimArgs := make([]string, 0, 4+len(opts.Args))
			shimArgs = append(shimArgs, "__sandbox-shim", fmt.Sprintf("--shim-fd=%d", ShimFD), "--", opts.Command)
			shimArgs = append(shimArgs, opts.Args...)
			cmd = exec.Command(exePath, shimArgs...)
			cmd.ExtraFiles = []*os.File{shimR}
		}
	}

	if !useShim {
		useSeatbelt := opts.Layer2.enabled() && (opts.Layer2.EnableSeatbelt || opts.Layer2.RequireDirIsolation)
		if useSeatbelt {
			resolvedCmd := opts.Command
			if lp, lerr := exec.LookPath(opts.Command); lerr == nil {
				resolvedCmd = lp
			} else if opts.Layer2.RequireDirIsolation {
				return nil, fmt.Errorf("resolve command %q for seatbelt: %w", opts.Command, lerr)
			}
			if absCmd, aerr := filepath.Abs(resolvedCmd); aerr == nil {
				resolvedCmd = absCmd
			}
			workDir := opts.Dir
			if strings.TrimSpace(workDir) == "" {
				workDir, _ = os.Getwd()
			}
			sandboxExecPath, serr := exec.LookPath("sandbox-exec")
			var profile string
			var perr error
			if serr == nil {
				profile, perr = BuildSeatbeltProfile(opts.Layer2, resolvedCmd, workDir)
			}
			if serr != nil || perr != nil {
				if opts.Layer2.RequireDirIsolation {
					if serr != nil {
						return nil, fmt.Errorf("sandbox: sandbox-exec unavailable for require_dir_isolation: %w", serr)
					}
					return nil, fmt.Errorf("sandbox: build seatbelt profile: %w", perr)
				}
				fmt.Fprintf(stderrOut, "wardcage sandbox: warning: Seatbelt unavailable (exec=%v profile=%v); continuing without Seatbelt\n", serr, perr)
				cmd = exec.Command(opts.Command, opts.Args...)
			} else {
				sbArgs := make([]string, 0, 3+len(opts.Args))
				sbArgs = append(sbArgs, "-p", profile, resolvedCmd)
				sbArgs = append(sbArgs, opts.Args...)
				cmd = exec.Command(sandboxExecPath, sbArgs...)
			}
		} else {
			cmd = exec.Command(opts.Command, opts.Args...)
		}
	}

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
			closeDarwinPair(shimR, shimW)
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
			closeDarwinPair(shimR, shimW)
			return nil, fmt.Errorf("create stdout pipe: %w", err)
		}
	}
	cmd.Stderr = stderrOut

	if err := cmd.Start(); err != nil {
		if stdinPipe != nil {
			_ = stdinPipe.Close()
		}
		if stdoutPipe != nil {
			_ = stdoutPipe.Close()
		}
		closeDarwinPair(shimR, shimW)
		return nil, fmt.Errorf("start child command %q: %w", opts.Command, err)
	}

	if shimR != nil {
		_ = shimR.Close()
	}
	if shimW != nil {
		payload, merr := json.Marshal(opts.Layer2)
		if merr == nil {
			_, _ = shimW.Write(payload)
		}
		_ = shimW.Close()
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

func countUIDProcessesDarwin(uid uint32) int {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all", 0)
	if err != nil {
		return 0
	}
	total := 0
	for _, kp := range procs {
		if kp.Eproc.Ucred.Uid == uid {
			total++
		}
	}
	return total
}

func computeSafeNprocLimitDarwin(cfg Layer2Config, rlimMax uint64, warnOut io.Writer) uint64 {
	requested := cfg.NprocLimit
	if requested == 0 {
		requested = DefaultNprocLimit
	}
	if !cfg.StrictNproc {
		uid := uint32(os.Getuid())
		procs := countUIDProcessesDarwin(uid)
		headroom := requested * 4
		if headroom < 256 {
			headroom = 256
		}
		safeFloor := uint64(procs) + headroom
		if requested < safeFloor {
			if warnOut != nil {
				fmt.Fprintf(warnOut, "wardcage sandbox: clamping Darwin RLIMIT_NPROC from %d to %d (uid=%d active_procs=%d)\n", requested, safeFloor, uid, procs)
			}
			requested = safeFloor
		}
	}
	return clampDarwinLimit(requested, rlimMax)
}

func applySelfLayer2OS(cfg Layer2Config, warnOut io.Writer) error {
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

	var curNproc unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NPROC, &curNproc); err == nil {
		limit := computeSafeNprocLimitDarwin(cfg, curNproc.Max, warnOut)
		_ = unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: limit, Max: curNproc.Max})
	}

	if cfg.CPULimitSec > 0 {
		var curCPU unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_CPU, &curCPU); err == nil {
			limit := clampDarwinLimit(cfg.CPULimitSec, curCPU.Max)
			_ = unix.Setrlimit(unix.RLIMIT_CPU, &unix.Rlimit{Cur: limit, Max: curCPU.Max})
		}
	}
	// NEVER set RLIMIT_AS on Darwin so V8/Node.js virtual memory reservations succeed.
	return nil
}

func runSelfLayer2ShimOS(args []string) error {
	shimFD := -1
	sepIdx := -1
	for i, arg := range args {
		if arg == "--" {
			sepIdx = i
			break
		}
		if strings.HasPrefix(arg, "--shim-fd=") {
			val := strings.TrimPrefix(arg, "--shim-fd=")
			n, err := strconv.Atoi(val)
			if err != nil || n < 3 {
				return fmt.Errorf("invalid --shim-fd value %q", val)
			}
			shimFD = n
		}
	}
	if shimFD < 3 {
		return errors.New("missing --shim-fd=<fd> argument")
	}
	if sepIdx < 0 || sepIdx+1 >= len(args) {
		return errors.New("missing target command after '--'")
	}

	shimFile := os.NewFile(uintptr(shimFD), "shim-fd")
	rawCfg, rerr := io.ReadAll(io.LimitReader(shimFile, 1<<20))
	_ = shimFile.Close()
	if rerr != nil {
		return fmt.Errorf("read shim config from fd %d: %w", shimFD, rerr)
	}

	if strings.TrimSpace(string(rawCfg)) == "" {
		return errors.New("layer2 shim config is empty")
	}
	var cfg Layer2Config
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return fmt.Errorf("decode shim config: %w", err)
	}

	targetCmd := args[sepIdx+1]
	resolvedCmd, err := exec.LookPath(targetCmd)
	if err != nil {
		return fmt.Errorf("resolve command %q: %w", targetCmd, err)
	}
	if absCmd, aerr := filepath.Abs(resolvedCmd); aerr == nil {
		resolvedCmd = absCmd
	}

	if err := applySelfLayer2OS(cfg, os.Stderr); err != nil {
		return err
	}

	if cfg.enabled() && (cfg.EnableSeatbelt || cfg.RequireDirIsolation) {
		sandboxExecPath, serr := exec.LookPath("sandbox-exec")
		workDir, _ := os.Getwd()
		var profile string
		var perr error
		if serr == nil {
			profile, perr = BuildSeatbeltProfile(cfg, resolvedCmd, workDir)
		}
		if serr != nil || perr != nil {
			if cfg.RequireDirIsolation {
				if serr != nil {
					return fmt.Errorf("sandbox: sandbox-exec unavailable for require_dir_isolation: %w", serr)
				}
				return fmt.Errorf("sandbox: build seatbelt profile: %w", perr)
			}
			fmt.Fprintf(os.Stderr, "wardcage sandbox: warning: Seatbelt unavailable (exec=%v profile=%v); continuing without Seatbelt\n", serr, perr)
		} else {
			sbArgs := make([]string, 0, 4+len(args[sepIdx+2:]))
			sbArgs = append(sbArgs, "sandbox-exec", "-p", profile, resolvedCmd)
			sbArgs = append(sbArgs, args[sepIdx+2:]...)
			return unix.Exec(sandboxExecPath, sbArgs, os.Environ())
		}
	}

	targetArgs := append([]string{targetCmd}, args[sepIdx+2:]...)
	return unix.Exec(resolvedCmd, targetArgs, os.Environ())
}
