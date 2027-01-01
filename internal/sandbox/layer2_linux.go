//go:build linux

package sandbox

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"context"

	"golang.org/x/sys/unix"
)

const (
	landlockAccessFSExecute    uint64 = 1 << 0
	landlockAccessFSWriteFile  uint64 = 1 << 1
	landlockAccessFSReadFile   uint64 = 1 << 2
	landlockAccessFSReadDir    uint64 = 1 << 3
	landlockAccessFSRemoveDir  uint64 = 1 << 4
	landlockAccessFSRemoveFile uint64 = 1 << 5
	landlockAccessFSMakeChar   uint64 = 1 << 6
	landlockAccessFSMakeDir    uint64 = 1 << 7
	landlockAccessFSMakeReg    uint64 = 1 << 8
	landlockAccessFSMakeSock   uint64 = 1 << 9
	landlockAccessFSMakeFIFO   uint64 = 1 << 10
	landlockAccessFSMakeBlock  uint64 = 1 << 11
	landlockAccessFSMakeSym    uint64 = 1 << 12

	landlockABIV1AllFS            uint64  = (1 << 13) - 1
	landlockFileMask              uint64  = landlockAccessFSExecute | landlockAccessFSWriteFile | landlockAccessFSReadFile
	landlockReadExec              uint64  = landlockAccessFSExecute | landlockAccessFSReadFile | landlockAccessFSReadDir
	landlockReadWrite             uint64  = landlockReadExec | landlockAccessFSWriteFile | landlockAccessFSRemoveDir | landlockAccessFSRemoveFile | landlockAccessFSMakeDir | landlockAccessFSMakeReg | landlockAccessFSMakeSym | landlockAccessFSMakeFIFO | landlockAccessFSMakeSock
	landlockReadWriteNoExec       uint64  = landlockReadWrite &^ landlockAccessFSExecute
	landlockCreateRulesetVersion  uintptr = 1
	landlockAccessNetBindTCP      uint64  = 1 << 0
	landlockAccessNetConnectTCP   uint64  = 1 << 1
	landlockRuleNetPort           uintptr = 2
)

type landlockRulesetAttr struct {
	HandledAccessFS uint64
}

type landlockRulesetAttrV4 struct {
	HandledAccessFS  uint64
	HandledAccessNet uint64
}

type landlockNetPortAttr struct {
	AllowedAccess uint64
	Port          uint64
}

// ManagedProcess represents a subprocess running under Linux Layer 2 isolation.
type ManagedProcess struct {
	cmd       *exec.Cmd
	pid       int
	pgid      int
	stdin     io.WriteCloser
	stdout    io.ReadCloser
	cgroupDir string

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
		p.cleanupCgroup()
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
	p.cleanupCgroup()
	return nil
}

func (p *ManagedProcess) cleanupCgroup() {
	if p.cgroupDir != "" {
		_ = os.Remove(p.cgroupDir)
		p.cgroupDir = ""
	}
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func startProcessOS(ctx context.Context, opts ProcessOptions) (*ManagedProcess, error) {
	if strings.TrimSpace(opts.Command) == "" {
		return nil, errors.New("sandbox: command cannot be empty")
	}

	stderrOut := opts.Stderr
	if stderrOut == nil {
		stderrOut = os.Stderr
	} else if stderrOut != os.Stderr && stderrOut != os.Stdout {
		// Guard custom io.Writer (such as a caller's *bytes.Buffer) shared between
		// exec.Cmd's stderr copier goroutine and parent-side sandbox diagnostics.
		stderrOut = &lockedWriter{w: stderrOut}
	}

	var (
		cmd   *exec.Cmd
		shimW *os.File
		shimR *os.File
	)

	useShim := !IsTestBinary() && opts.Layer2.enabled()
	if useShim {
		exePath, err := os.Executable()
		if err != nil {
			if opts.Layer2.RequireDirIsolation {
				return nil, fmt.Errorf("sandbox: os.Executable required for require_dir_isolation: %w", err)
			}
			fmt.Fprintf(stderrOut, "wardcage sandbox: os.Executable failed (%v); falling back to direct Layer 2 spawn\n", err)
			useShim = false
		} else {
			r, w, perr := os.Pipe()
			if perr != nil {
				return nil, fmt.Errorf("create shim config pipe: %w", perr)
			}
			shimR = r
			shimW = w
			shimArgs := make([]string, 0, 4+len(opts.Args))
			shimArgs = append(shimArgs, "__sandbox-shim", fmt.Sprintf("--shim-fd=%d", ShimFD), "--", opts.Command)
			shimArgs = append(shimArgs, opts.Args...)
			cmd = exec.Command(exePath, shimArgs...)
			cmd.ExtraFiles = []*os.File{shimR}
		}
	}

	if !useShim {
		cmd = exec.Command(opts.Command, opts.Args...)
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
			closePair(shimR, shimW)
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
			closePair(shimR, shimW)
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
		closePair(shimR, shimW)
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

	if opts.Layer2.enabled() {
		if !useShim {
			applyParentPrlimitsLinux(pid, opts.Layer2, stderrOut)
		}
		if !opts.Layer2.DisableCgroups {
			mp.cgroupDir = tryAttachCgroupV2(pid, opts.Layer2)
		}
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

func closePair(a, b *os.File) {
	if a != nil {
		_ = a.Close()
	}
	if b != nil {
		_ = b.Close()
	}
}

func applyParentPrlimitsLinux(pid int, cfg Layer2Config, warnOut io.Writer) {
	nofile := cfg.NofileLimit
	if nofile == 0 {
		nofile = DefaultNofileLimit
	}
	var curNofile unix.Rlimit
	if err := unix.Prlimit(pid, unix.RLIMIT_NOFILE, nil, &curNofile); err == nil {
		limit := clampToMax(nofile, curNofile.Max)
		newNofile := unix.Rlimit{Cur: limit, Max: limit}
		_ = unix.Prlimit(pid, unix.RLIMIT_NOFILE, &newNofile, nil)
	}

	var curNproc unix.Rlimit
	if err := unix.Prlimit(pid, unix.RLIMIT_NPROC, nil, &curNproc); err == nil {
		limit := computeSafeNprocLimit(cfg, curNproc.Max, warnOut)
		newNproc := unix.Rlimit{Cur: limit, Max: limit}
		_ = unix.Prlimit(pid, unix.RLIMIT_NPROC, &newNproc, nil)
	}

	if cfg.CPULimitSec > 0 {
		var curCPU unix.Rlimit
		if err := unix.Prlimit(pid, unix.RLIMIT_CPU, nil, &curCPU); err == nil {
			limit := clampToMax(cfg.CPULimitSec, curCPU.Max)
			newCPU := unix.Rlimit{Cur: limit, Max: curCPU.Max}
			_ = unix.Prlimit(pid, unix.RLIMIT_CPU, &newCPU, nil)
		}
	}
}

func clampToMax(val, max uint64) uint64 {
	if max != unix.RLIM_INFINITY && val > max {
		return max
	}
	return val
}

func isASCIIPID(name string) bool {
	if len(name) == 0 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

func parseFirstASCIIInt(b []byte) (int, bool) {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	if i >= len(b) || b[i] < '0' || b[i] > '9' {
		return 0, false
	}
	val := 0
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		val = val*10 + int(b[i]-'0')
		i++
	}
	return val, true
}

// countUIDTasks scans /proc/*/status to count active threads/tasks owned by uid.
func countUIDTasks(uid int) int {
	if uid < 0 {
		return 0
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	total := 0
	uid32 := uint32(uid)
	buf := make([]byte, 0, 4096)
	var st unix.Stat_t
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || !isASCIIPID(name) {
			continue
		}
		procDir := "/proc/" + name
		if err := unix.Stat(procDir, &st); err != nil || st.Uid != uid32 {
			continue
		}
		f, err := os.Open(procDir + "/status")
		if err != nil {
			continue
		}
		buf = buf[:0]
		readFailed := false
		for {
			if len(buf) == cap(buf) {
				if cap(buf) >= 64*1024 {
					break
				}
				grown := make([]byte, len(buf), cap(buf)*2)
				copy(grown, buf)
				buf = grown
			}
			n, rerr := f.Read(buf[len(buf):cap(buf)])
			buf = buf[:len(buf)+n]
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					readFailed = true
				}
				break
			}
		}
		_ = f.Close()
		if readFailed {
			continue
		}
		realUID := -1
		threads := 1
		foundUID := false
		foundThreads := false
		rem := buf
		for len(rem) > 0 && (!foundUID || !foundThreads) {
			line, rest, _ := bytes.Cut(rem, []byte{'\n'})
			rem = rest
			if bytes.HasPrefix(line, []byte("Uid:")) {
				if v, ok := parseFirstASCIIInt(line[4:]); ok {
					realUID = v
					foundUID = true
				}
			} else if bytes.HasPrefix(line, []byte("Threads:")) {
				if v, ok := parseFirstASCIIInt(line[8:]); ok && v > 0 {
					threads = v
					foundThreads = true
				}
			}
		}
		if realUID == uid {
			total += threads
		}
	}
	return total
}

func computeSafeNprocLimit(cfg Layer2Config, rlimMax uint64, warnOut io.Writer) uint64 {
	requested := cfg.NprocLimit
	if requested == 0 {
		requested = DefaultNprocLimit
	}
	if !cfg.StrictNproc {
		uid := os.Getuid()
		tasks := countUIDTasks(uid)
		// RLIMIT_NPROC is accounted per-UID across all concurrent processes/threads.
		// Leave sufficient headroom for concurrent MCP wrap/child trees (e.g. Go -race / Node.js)
		// while still capping runaway fork bombs.
		headroom := requested * 4
		if headroom < 256 {
			headroom = 256
		}
		safeFloor := uint64(tasks) + headroom
		if requested < safeFloor {
			if warnOut != nil {
				fmt.Fprintf(warnOut, "wardcage sandbox: clamping RLIMIT_NPROC from %d to %d (uid=%d active_tasks=%d)\n", requested, safeFloor, uid, tasks)
			}
			requested = safeFloor
		}
	}
	return clampToMax(requested, rlimMax)
}

func tryAttachCgroupV2(pid int, cfg Layer2Config) string {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return ""
	}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	var relCgroup string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.HasPrefix(line, "0::") {
			relCgroup = strings.TrimPrefix(line, "0::")
			break
		}
	}
	if relCgroup == "" {
		return ""
	}
	parentCgroup := filepath.Join("/sys/fs/cgroup", filepath.Clean(relCgroup))
	subDir := filepath.Join(parentCgroup, fmt.Sprintf("wardcage-%d", pid))
	if err := os.Mkdir(subDir, 0o755); err != nil {
		return ""
	}
	memLimit := cfg.MemoryLimitBytes
	if memLimit == 0 {
		memLimit = DefaultMemoryLimitBytes
	}
	nprocLimit := cfg.NprocLimit
	if nprocLimit == 0 {
		nprocLimit = DefaultNprocLimit
	}
	_ = os.WriteFile(filepath.Join(subDir, "memory.max"), []byte(strconv.FormatUint(memLimit, 10)), 0o644)
	_ = os.WriteFile(filepath.Join(subDir, "pids.max"), []byte(strconv.FormatUint(nprocLimit, 10)), 0o644)
	if err := os.WriteFile(filepath.Join(subDir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644); err != nil {
		_ = os.Remove(subDir)
		return ""
	}
	return subDir
}

func applySelfLayer2OS(cfg Layer2Config, warnOut io.Writer) error {
	return applySelfLayer2WithTarget(cfg, "", warnOut)
}

func applySelfLayer2WithTarget(cfg Layer2Config, targetBinary string, warnOut io.Writer) error {
	if warnOut == nil {
		warnOut = os.Stderr
	}
	if !cfg.enabled() {
		return nil
	}

	// PR_SET_NO_NEW_PRIVS and landlock_restrict_self are per-OS-thread attributes on Linux.
	// Pin the goroutine to its OS thread so subsequent Landlock restriction and unix.Exec
	// cannot migrate to an unrestricted thread.
	runtime.LockOSThread()

	// 1. PR_SET_NO_NEW_PRIVS (required for Landlock and privilege drop).
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		if cfg.RequireDirIsolation || cfg.RequireNetIsolation {
			return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS) failed with required isolation: %w", err)
		}
		fmt.Fprintf(warnOut, "wardcage sandbox: warning: prctl(PR_SET_NO_NEW_PRIVS) failed: %v\n", err)
	}

	// 2. Apply RLIMIT_NOFILE, RLIMIT_NPROC, and optional RLIMIT_CPU (NEVER RLIMIT_AS!).
	nofile := cfg.NofileLimit
	if nofile == 0 {
		nofile = DefaultNofileLimit
	}
	var curNofile unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &curNofile); err == nil {
		limit := clampToMax(nofile, curNofile.Max)
		_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: limit, Max: limit})
	}

	var curNproc unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NPROC, &curNproc); err == nil {
		limit := computeSafeNprocLimit(cfg, curNproc.Max, warnOut)
		_ = unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: limit, Max: limit})
	}

	if cfg.CPULimitSec > 0 {
		var curCPU unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_CPU, &curCPU); err == nil {
			limit := clampToMax(cfg.CPULimitSec, curCPU.Max)
			_ = unix.Setrlimit(unix.RLIMIT_CPU, &unix.Rlimit{Cur: limit, Max: curCPU.Max})
		}
	}

	// 3. Apply Landlock LSM when WriteTokenFile, RequireDirIsolation, or RequireNetIsolation is enabled.
	if cfg.WriteTokenFile || cfg.RequireDirIsolation || cfg.RequireNetIsolation {
		if err := applyLandlockLSM(cfg, targetBinary, warnOut); err != nil {
			if cfg.RequireDirIsolation || cfg.RequireNetIsolation {
				return fmt.Errorf("Landlock isolation failed with required isolation: %w", err)
			}
			fmt.Fprintf(warnOut, "wardcage sandbox: warning: Landlock LSM unavailable (%v); continuing with non-Landlock isolation\n", err)
		}
	}

	return nil
}

func probeLandlockABI() (int, error) {
	r1, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		0, 0,
		landlockCreateRulesetVersion,
	)
	if errno != 0 {
		if errno == unix.ENOSYS || errno == unix.EOPNOTSUPP {
			return 0, fmt.Errorf("kernel does not support Landlock (%v)", errno)
		}
		return 0, fmt.Errorf("landlock_create_ruleset(VERSION): %v", errno)
	}
	return int(r1), nil
}

func isPathWithin(parent, child string) bool {
	if parent == "" || child == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(parent), filepath.Clean(child))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}

func applyLandlockLSM(cfg Layer2Config, targetBinary string, warnOut io.Writer) error {
	abi, abiErr := probeLandlockABI()
	if abiErr != nil {
		return abiErr
	}
	if cfg.RequireNetIsolation && abi < 4 {
		return fmt.Errorf("Landlock ABI v%d (< 4) cannot enforce network isolation", abi)
	}
	if cfg.RestrictNetwork && abi < 4 && warnOut != nil {
		fmt.Fprintf(warnOut, "wardcage sandbox: warning: Landlock ABI v%d (< 4) lacks TCP network filtering\n", abi)
	}

	var (
		r1    uintptr
		errno unix.Errno
	)
	useNet := (cfg.RestrictNetwork || cfg.RequireNetIsolation) && abi >= 4
	if useNet {
		attrV4 := landlockRulesetAttrV4{
			HandledAccessFS:  landlockABIV1AllFS,
			HandledAccessNet: landlockAccessNetBindTCP | landlockAccessNetConnectTCP,
		}
		r1, _, errno = unix.Syscall(
			unix.SYS_LANDLOCK_CREATE_RULESET,
			uintptr(unsafe.Pointer(&attrV4)),
			unsafe.Sizeof(attrV4),
			0,
		)
	} else {
		attr := landlockRulesetAttr{
			HandledAccessFS: landlockABIV1AllFS,
		}
		r1, _, errno = unix.Syscall(
			unix.SYS_LANDLOCK_CREATE_RULESET,
			uintptr(unsafe.Pointer(&attr)),
			unsafe.Sizeof(attr),
			0,
		)
	}
	if errno != 0 {
		if errno == unix.ENOSYS || errno == unix.EOPNOTSUPP {
			return fmt.Errorf("kernel does not support Landlock (%v)", errno)
		}
		return fmt.Errorf("landlock_create_ruleset: %v", errno)
	}
	rulesetFD := int(r1)
	defer func() { _ = unix.Close(rulesetFD) }()

	if useNet {
		for _, port := range cfg.AllowedNetPorts {
			if port == 0 {
				continue
			}
			netAttr := landlockNetPortAttr{
				AllowedAccess: landlockAccessNetConnectTCP,
				Port:          uint64(port),
			}
			_, _, rerr := unix.Syscall6(
				unix.SYS_LANDLOCK_ADD_RULE,
				uintptr(rulesetFD),
				landlockRuleNetPort,
				uintptr(unsafe.Pointer(&netAttr)),
				0, 0, 0,
			)
			if rerr != 0 {
				if cfg.RequireDirIsolation || cfg.RequireNetIsolation {
					return fmt.Errorf("landlock_add_rule(net_port %d): %v", port, rerr)
				}
				if warnOut != nil {
					fmt.Fprintf(warnOut, "wardcage sandbox: warning: landlock_add_rule(net_port %d) failed: %v\n", port, rerr)
				}
			}
		}
	}

	stateDirClean := ""
	evalStateDir := ""
	if strings.TrimSpace(cfg.StateDir) != "" {
		stateDirClean = filepath.Clean(cfg.StateDir)
		if resolved, rerr := filepath.EvalSymlinks(stateDirClean); rerr == nil {
			evalStateDir = filepath.Clean(resolved)
		}
	}

	isolatedHomeClean := ""
	if strings.TrimSpace(cfg.IsolatedHome) != "" {
		cleanHome := filepath.Clean(cfg.IsolatedHome)
		if resolved, rerr := filepath.EvalSymlinks(cleanHome); rerr == nil {
			isolatedHomeClean = filepath.Clean(resolved)
		} else {
			isolatedHomeClean = cleanHome
		}
	}

	conflictsWithStateDir := func(p string) bool {
		clean := filepath.Clean(p)
		if stateDirClean != "" && (isPathWithin(stateDirClean, clean) || isPathWithin(clean, stateDirClean)) {
			return true
		}
		if evalStateDir != "" && (isPathWithin(evalStateDir, clean) || isPathWithin(clean, evalStateDir)) {
			return true
		}
		return false
	}

	addRule := func(path string, access uint64) error {
		clean := filepath.Clean(path)
		if conflictsWithStateDir(clean) {
			// Never allow broad access to a parent containing StateDir (e.g. /tmp when StateDir is inside /tmp).
			return nil
		}
		fd, oerr := unix.Open(clean, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oerr != nil {
			return oerr
		}
		defer func() { _ = unix.Close(fd) }()

		var st unix.Stat_t
		if ferr := unix.Fstat(fd, &st); ferr != nil {
			return ferr
		}
		if (st.Mode & unix.S_IFMT) == unix.S_IFLNK {
			return fmt.Errorf("symlink rejected in Landlock rule: %q", clean)
		}
		effAccess := access
		if (st.Mode & unix.S_IFMT) != unix.S_IFDIR {
			effAccess &= landlockFileMask
		}
		if effAccess == 0 {
			return nil
		}

		// struct landlock_path_beneath_attr { __u64 allowed_access; __s32 parent_fd; } __attribute__((packed));
		var buf [12]byte
		binary.NativeEndian.PutUint64(buf[0:8], effAccess)
		binary.NativeEndian.PutUint32(buf[8:12], uint32(int32(fd)))

		_, _, rerr := unix.Syscall6(
			unix.SYS_LANDLOCK_ADD_RULE,
			uintptr(rulesetFD),
			uintptr(unix.LANDLOCK_RULE_PATH_BENEATH),
			uintptr(unsafe.Pointer(&buf[0])),
			0, 0, 0,
		)
		if rerr != 0 {
			if warnOut != nil {
				fmt.Fprintf(warnOut, "wardcage sandbox: warning: landlock_add_rule(%q) failed: %v\n", clean, rerr)
			}
			return rerr
		}
		return nil
	}

	// Standard system runtime read/exec roots (distro symlinks like /bin -> /usr/bin are safely skipped).
	for _, sysPath := range []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/opt", "/proc", "/dev"} {
		_ = addRule(sysPath, landlockReadExec)
	}
	if exe, err := os.Executable(); err == nil {
		_ = addRule(filepath.Dir(exe), landlockReadExec)
	}
	// Grant read+exec strictly on the single target binary (never its parent dir such as /tmp)
	// so unix.Exec succeeds after landlock_restrict_self even when StateDir also lives under /tmp.
	// 同时为 */bin/<exe> 形态的解释器前缀（如 nvm/pyenv/uv/.venv，排除 /、~、/usr、/bin、StateDir、/tmp 与 IsolatedHome）
	// 授予 landlockReadExec，便于解释器加载标准库与依赖模块。
	isExcludedExecPrefix := func(p string) bool {
		clean := filepath.Clean(p)
		if clean == "" || clean == "." || clean == "/" || clean == "~" || clean == "/usr" || clean == "/bin" {
			return true
		}
		if clean == "/tmp" || clean == "/var/tmp" {
			return true
		}
		if tmpDir := filepath.Clean(os.TempDir()); tmpDir != "" && clean == tmpDir {
			return true
		}
		if home, herr := os.UserHomeDir(); herr == nil && strings.TrimSpace(home) != "" {
			cleanHome := filepath.Clean(home)
			if clean == cleanHome {
				return true
			}
			if evalHome, eerr := filepath.EvalSymlinks(cleanHome); eerr == nil && clean == filepath.Clean(evalHome) {
				return true
			}
		}
		if conflictsWithStateDir(clean) {
			return true
		}
		if isolatedHomeClean != "" && (isPathWithin(isolatedHomeClean, clean) || isPathWithin(clean, isolatedHomeClean)) {
			return true
		}
		return false
	}
	grantInterpreterPrefix := func(binPath string) {
		cleanBin := filepath.Clean(binPath)
		binDir := filepath.Dir(cleanBin)
		if filepath.Base(binDir) != "bin" {
			return
		}
		prefix := filepath.Dir(binDir)
		evalPrefix := prefix
		if resolved, rerr := filepath.EvalSymlinks(prefix); rerr == nil {
			evalPrefix = filepath.Clean(resolved)
		}
		if isExcludedExecPrefix(prefix) || isExcludedExecPrefix(evalPrefix) {
			return
		}
		_ = addRule(evalPrefix, landlockReadExec)
	}

	if strings.TrimSpace(targetBinary) != "" {
		_ = addRule(targetBinary, landlockAccessFSExecute|landlockAccessFSReadFile)
		grantInterpreterPrefix(targetBinary)
		if evalBin, err := filepath.EvalSymlinks(targetBinary); err == nil && evalBin != targetBinary {
			_ = addRule(evalBin, landlockAccessFSExecute|landlockAccessFSReadFile)
			grantInterpreterPrefix(evalBin)
		}
	}
	if wd, err := os.Getwd(); err == nil && !conflictsWithStateDir(wd) {
		_ = addRule(wd, landlockReadExec)
	}
	// Allow /tmp without execute permission only if StateDir does not live inside /tmp.
	if tmpDir := os.TempDir(); tmpDir != "" && !conflictsWithStateDir(tmpDir) {
		_ = addRule(tmpDir, landlockReadWriteNoExec)
	}
	// 对独立隔离 HOME 目录仅授予非执行读写权限，严禁赋予执行权限。
	if isolatedHomeClean != "" && !conflictsWithStateDir(isolatedHomeClean) {
		_ = addRule(isolatedHomeClean, landlockReadWriteNoExec)
	}

	for _, root := range cfg.AllowedRoots {
		if strings.TrimSpace(root) == "" {
			continue
		}
		if err := addRule(root, landlockReadWrite); err != nil {
			if cfg.RequireDirIsolation {
				return fmt.Errorf("Landlock allowed root %q rejected: %w", root, err)
			}
		}
	}

	_, _, rerr := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFD), 0, 0)
	if rerr != 0 {
		return fmt.Errorf("landlock_restrict_self: %v", rerr)
	}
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

	// Pin to one OS thread across PR_SET_NO_NEW_PRIVS -> landlock_restrict_self -> unix.Exec.
	runtime.LockOSThread()
	if err := applySelfLayer2WithTarget(cfg, resolvedCmd, os.Stderr); err != nil {
		return err
	}

	targetArgs := append([]string{targetCmd}, args[sepIdx+2:]...)
	return unix.Exec(resolvedCmd, targetArgs, os.Environ())
}
