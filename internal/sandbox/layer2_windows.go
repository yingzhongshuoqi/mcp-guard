//go:build windows

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ConfigureNoWindowCmd configures cmd on Windows to suppress any console window popup.
func ConfigureNoWindowCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_NO_WINDOW
}

const (
	disableMaxPrivilegeFlag    uint32 = 0x1
	securityMandatoryMediumRID uint32 = 0x2000
)

var procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

// ManagedProcess represents a subprocess running under Windows Layer 2 isolation
// (CREATE_SUSPENDED + StartupInfoEx PROC_THREAD_ATTRIBUTE_HANDLE_LIST + JobObject + optional Restricted Token).
type ManagedProcess struct {
	mu      sync.Mutex
	pid     int
	job     windows.Handle
	proc    windows.Handle
	stdin   io.WriteCloser
	stdout  io.ReadCloser
	drainWg sync.WaitGroup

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
	return p.pid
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
		p.mu.Lock()
		proc := p.proc
		p.mu.Unlock()

		var waitErr error
		if proc != 0 {
			event, err := windows.WaitForSingleObject(proc, windows.INFINITE)
			if err != nil {
				waitErr = err
			} else if event != windows.WAIT_OBJECT_0 {
				waitErr = fmt.Errorf("WaitForSingleObject returned %d", event)
			} else {
				var code uint32
				if gerr := windows.GetExitCodeProcess(proc, &code); gerr != nil {
					waitErr = gerr
				} else if code != 0 {
					waitErr = fmt.Errorf("exit status %d", code)
				}
			}
		}

		// Wait for stdout/stderr drain goroutines before returning.
		p.drainWg.Wait()
		close(p.waitDone)

		p.mu.Lock()
		if p.proc != 0 {
			_ = windows.CloseHandle(p.proc)
			p.proc = 0
		}
		p.mu.Unlock()

		p.waitErr = waitErr
	})
	return p.waitErr
}

func (p *ManagedProcess) Kill() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	job := p.job
	p.job = 0
	proc := p.proc
	stdin := p.stdin
	p.mu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}

	var firstErr error
	hadJob := job != 0
	if hadJob {
		if err := windows.TerminateJobObject(job, 1); err != nil {
			firstErr = err
		}
		_ = windows.CloseHandle(job)
	}
	if proc != 0 {
		if err := windows.TerminateProcess(proc, 1); err != nil && !hadJob && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Terminate 在 Windows 上委托 Kill() 终止进程树。
func (p *ManagedProcess) Terminate() error {
	return p.Kill()
}

func (p *ManagedProcess) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	job := p.job
	p.job = 0
	proc := p.proc
	p.proc = 0
	stdin := p.stdin
	p.mu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}
	var firstErr error
	if job != 0 {
		if err := windows.CloseHandle(job); err != nil {
			firstErr = err
		}
	}
	if proc != 0 {
		if err := windows.CloseHandle(proc); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func createUnicodeEnvBlock(env []string) *uint16 {
	if env == nil {
		return nil
	}
	if len(env) == 0 {
		empty := []uint16{0, 0}
		return &empty[0]
	}
	var total []uint16
	for _, entry := range env {
		if strings.IndexByte(entry, 0) >= 0 {
			continue
		}
		total = append(total, utf16.Encode([]rune(entry))...)
		total = append(total, 0)
	}
	total = append(total, 0)
	if len(total) < 2 {
		total = []uint16{0, 0}
	}
	return &total[0]
}

func createRestrictedPrimaryTokenWithIntegrity(lowIL bool) (windows.Token, error) {
	var procTok windows.Token
	err := windows.OpenProcessToken(
		windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT,
		&procTok,
	)
	if err != nil {
		return 0, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer func() { _ = procTok.Close() }()

	var restricted windows.Token
	r1, _, callErr := procCreateRestrictedToken.Call(
		uintptr(procTok),
		uintptr(disableMaxPrivilegeFlag),
		0, 0,
		0, 0,
		0, 0,
		uintptr(unsafe.Pointer(&restricted)),
	)
	if r1 == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", callErr)
	}
	if lowIL {
		if lerr := setTokenLowIntegrityLevel(restricted); lerr != nil {
			_ = restricted.Close()
			return 0, lerr
		}
	} else {
		// 显式将高于 Medium IL（如提权宿主的 High IL S-1-16-12288）的令牌降至 Medium IL (S-1-16-8192)；
		// 若当前已为 Medium 或更低（如 Low IL），保持不提权。
		if cerr := capTokenIntegrityToMedium(restricted); cerr != nil {
			_ = restricted.Close()
			return 0, cerr
		}
	}
	return restricted, nil
}

func setTokenIntegrityLevelSID(tok windows.Token, sidStr string) error {
	sid, err := windows.StringToSid(sidStr)
	if err != nil {
		return fmt.Errorf("StringToSid(%s): %w", sidStr, err)
	}
	tml := windows.Tokenmandatorylabel{
		Label: windows.SIDAndAttributes{
			Sid:        sid,
			Attributes: windows.SE_GROUP_INTEGRITY,
		},
	}
	err = windows.SetTokenInformation(
		tok,
		windows.TokenIntegrityLevel,
		(*byte)(unsafe.Pointer(&tml)),
		tml.Size(),
	)
	runtime.KeepAlive(sid)
	runtime.KeepAlive(&tml)
	if err != nil {
		return fmt.Errorf("SetTokenInformation(TokenIntegrityLevel): %w", err)
	}
	return nil
}

func setTokenLowIntegrityLevel(tok windows.Token) error {
	return setTokenIntegrityLevelSID(tok, "S-1-16-4096")
}

func capTokenIntegrityToMedium(tok windows.Token) error {
	buf := make([]uintptr, 32)
	byteLen := uint32(len(buf)) * uint32(unsafe.Sizeof(uintptr(0)))
	var retLen uint32
	err := windows.GetTokenInformation(
		tok,
		windows.TokenIntegrityLevel,
		(*byte)(unsafe.Pointer(&buf[0])),
		byteLen,
		&retLen,
	)
	if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) && retLen > byteLen && retLen <= 4096 {
		wordSize := uint32(unsafe.Sizeof(uintptr(0)))
		words := (retLen + wordSize - 1) / wordSize
		buf = make([]uintptr, words)
		byteLen = uint32(len(buf)) * wordSize
		err = windows.GetTokenInformation(
			tok,
			windows.TokenIntegrityLevel,
			(*byte)(unsafe.Pointer(&buf[0])),
			byteLen,
			&retLen,
		)
	}
	if err != nil {
		return fmt.Errorf("GetTokenInformation(TokenIntegrityLevel): %w", err)
	}
	tml := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
	if tml.Label.Sid == nil {
		runtime.KeepAlive(buf)
		return errors.New("TokenIntegrityLevel returned nil SID")
	}
	ilSID := tml.Label.Sid.String()
	runtime.KeepAlive(buf)

	if !strings.HasPrefix(ilSID, "S-1-16-") {
		return fmt.Errorf("unexpected TokenIntegrityLevel SID %q", ilSID)
	}
	rid, perr := strconv.ParseUint(strings.TrimPrefix(ilSID, "S-1-16-"), 10, 32)
	if perr != nil {
		return fmt.Errorf("parse TokenIntegrityLevel SID %q: %w", ilSID, perr)
	}
	if uint32(rid) > securityMandatoryMediumRID {
		return setTokenIntegrityLevelSID(tok, "S-1-16-8192")
	}
	return nil
}

func createRestrictedPrimaryToken() (windows.Token, error) {
	return createRestrictedPrimaryTokenWithIntegrity(true)
}

func deduplicateHandles(handles []windows.Handle) []windows.Handle {
	seen := make(map[windows.Handle]struct{}, len(handles))
	out := make([]windows.Handle, 0, len(handles))
	for _, h := range handles {
		if h == 0 || h == windows.InvalidHandle {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out
}

func resolveWindowsMemoryLimitBytes(cfg Layer2Config) uint64 {
	if cfg.MemoryLimitBytes > 0 {
		return cfg.MemoryLimitBytes
	}
	if cfg.MemoryLimitMB > 0 {
		const maxUint64 = ^uint64(0)
		mb := uint64(cfg.MemoryLimitMB)
		if mb > maxUint64/(1024*1024) {
			return maxUint64
		}
		return mb * 1024 * 1024
	}
	return DefaultWindowsMemoryLimitBytes
}

func startProcessOS(ctx context.Context, opts ProcessOptions) (*ManagedProcess, error) {
	if strings.TrimSpace(opts.Command) == "" {
		return nil, errors.New("sandbox: command cannot be empty")
	}

	resolvedCmd, err := exec.LookPath(opts.Command)
	if err != nil {
		return nil, fmt.Errorf("resolve command %q: %w", opts.Command, err)
	}

	stderrOut := opts.Stderr
	if stderrOut == nil {
		stderrOut = os.Stderr
	}

	// Create 3 OS pipes (Go os.Pipe sets HANDLE_FLAG_INHERIT=0 on all ends).
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create stdin pipe: %w", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		return nil, fmt.Errorf("create stdout pipe: %w", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, fmt.Errorf("create stderr pipe: %w", err)
	}

	closeAllPipes := func() {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
	}

	childStdinH := windows.Handle(stdinR.Fd())
	childStdoutH := windows.Handle(stdoutW.Fd())
	childStderrH := windows.Handle(stderrW.Fd())

	for _, h := range []windows.Handle{childStdinH, childStdoutH, childStderrH} {
		if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			closeAllPipes()
			return nil, fmt.Errorf("SetHandleInformation: %w", err)
		}
	}

	handleList := deduplicateHandles([]windows.Handle{childStdinH, childStdoutH, childStderrH})
	attrList, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		closeAllPipes()
		return nil, fmt.Errorf("NewProcThreadAttributeList: %w", err)
	}
	defer attrList.Delete()

	if err := attrList.Update(
		windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
		unsafe.Pointer(&handleList[0]),
		uintptr(len(handleList))*unsafe.Sizeof(handleList[0]),
	); err != nil {
		closeAllPipes()
		return nil, fmt.Errorf("UpdateProcThreadAttribute(HANDLE_LIST): %w", err)
	}

	var siEx windows.StartupInfoEx
	siEx.StartupInfo.Cb = uint32(unsafe.Sizeof(siEx))
	siEx.StartupInfo.Flags = windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW
	siEx.StartupInfo.ShowWindow = windows.SW_HIDE
	siEx.StartupInfo.StdInput = childStdinH
	siEx.StartupInfo.StdOutput = childStdoutH
	siEx.StartupInfo.StdErr = childStderrH
	siEx.ProcThreadAttributeList = attrList.List()

	appPath := resolvedCmd
	var cmdLineStr string
	if nodeExe, nodeArgs, ok := TryResolveWindowsNodeEntry(resolvedCmd, opts.Args); ok {
		// 优先直调同级 node.exe 与 cli.js，绕过 cmd.exe 对 % / " / ! 的限制。
		appPath = nodeExe
		cmdLineStr = windows.ComposeCommandLine(append([]string{nodeExe}, nodeArgs...))
	} else if IsWindowsBatchFile(resolvedCmd) {
		comspec, _, _, werr := ResolveWindowsCmdWrapper(resolvedCmd, opts.Args)
		if werr != nil {
			closeAllPipes()
			return nil, werr
		}
		batchLine, berr := ComposeWindowsBatchCommandLine(comspec, resolvedCmd, opts.Args)
		if berr != nil {
			closeAllPipes()
			return nil, berr
		}
		appPath = comspec
		cmdLineStr = batchLine
	} else {
		cmdLineStr = windows.ComposeCommandLine(append([]string{resolvedCmd}, opts.Args...))
	}

	app16, err := windows.UTF16PtrFromString(appPath)
	if err != nil {
		closeAllPipes()
		return nil, err
	}
	cmdLine16, err := windows.UTF16PtrFromString(cmdLineStr)
	if err != nil {
		closeAllPipes()
		return nil, err
	}

	var dir16 *uint16
	if strings.TrimSpace(opts.Dir) != "" {
		dir16, err = windows.UTF16PtrFromString(opts.Dir)
		if err != nil {
			closeAllPipes()
			return nil, err
		}
	}

	envBlock := createUnicodeEnvBlock(opts.Env)

	flags := uint32(windows.CREATE_SUSPENDED |
		windows.CREATE_UNICODE_ENVIRONMENT |
		windows.CREATE_NEW_PROCESS_GROUP |
		windows.CREATE_NO_WINDOW |
		windows.EXTENDED_STARTUPINFO_PRESENT)

	var pi windows.ProcessInformation
	launched := false

	// Step 1/2: 仅当 LowIntegrity == true 时启用 Low IL (S-1-16-4096)；
	// 默认 false 时结合 WriteTokenFile || RequireDirIsolation 使用 Medium IL + DISABLE_MAX_PRIVILEGE。
	if opts.Layer2.enabled() && (opts.Layer2.LowIntegrity || opts.Layer2.WriteTokenFile || opts.Layer2.RequireDirIsolation) {
		if opts.Layer2.LowIntegrity {
			tok, terr := createRestrictedPrimaryToken()
			if terr != nil {
				if opts.Layer2.RequireDirIsolation {
					closeAllPipes()
					return nil, fmt.Errorf("restricted low-IL token failed with require_dir_isolation: %w", terr)
				}
				fmt.Fprintf(stderrOut, "wardcage sandbox: warning: restricted low-IL token unavailable (%v); trying DISABLE_MAX_PRIVILEGE\n", terr)
			} else {
				cerr := windows.CreateProcessAsUser(
					tok,
					app16,
					cmdLine16,
					nil,
					nil,
					true,
					flags,
					envBlock,
					dir16,
					&siEx.StartupInfo,
					&pi,
				)
				_ = tok.Close()
				if cerr == nil {
					launched = true
				} else if opts.Layer2.RequireDirIsolation {
					closeAllPipes()
					return nil, fmt.Errorf("CreateProcessAsUser (low-IL restricted token) failed with require_dir_isolation: %w", cerr)
				} else {
					fmt.Fprintf(stderrOut, "wardcage sandbox: warning: CreateProcessAsUser with Low IL failed (%v); trying DISABLE_MAX_PRIVILEGE without Low IL\n", cerr)
				}
			}
		}

		if !launched {
			tokNoIL, terr2 := createRestrictedPrimaryTokenWithIntegrity(false)
			if terr2 != nil {
				if opts.Layer2.RequireDirIsolation {
					closeAllPipes()
					return nil, fmt.Errorf("restricted token failed with require_dir_isolation: %w", terr2)
				}
				fmt.Fprintf(stderrOut, "wardcage sandbox: warning: restricted token unavailable (%v); falling back to CreateProcessW\n", terr2)
			} else {
				cerr2 := windows.CreateProcessAsUser(
					tokNoIL,
					app16,
					cmdLine16,
					nil,
					nil,
					true,
					flags,
					envBlock,
					dir16,
					&siEx.StartupInfo,
					&pi,
				)
				_ = tokNoIL.Close()
				if cerr2 == nil {
					launched = true
				} else if opts.Layer2.RequireDirIsolation {
					closeAllPipes()
					return nil, fmt.Errorf("CreateProcessAsUser (restricted token) failed with require_dir_isolation: %w", cerr2)
				} else {
					fmt.Fprintf(stderrOut, "wardcage sandbox: warning: CreateProcessAsUser without Low IL failed (%v); falling back to CreateProcessW\n", cerr2)
				}
			}
		}
	}

	if !launched {
		if err := windows.CreateProcess(
			app16,
			cmdLine16,
			nil,
			nil,
			true,
			flags,
			envBlock,
			dir16,
			&siEx.StartupInfo,
			&pi,
		); err != nil {
			closeAllPipes()
			return nil, fmt.Errorf("CreateProcess(%q): %w", opts.Command, err)
		}
	}

	runtime.KeepAlive(handleList)
	runtime.KeepAlive(envBlock)
	runtime.KeepAlive(app16)
	runtime.KeepAlive(cmdLine16)
	runtime.KeepAlive(dir16)

	// Close child-side pipe ends in parent immediately so EOF propagates cleanly.
	_ = stdinR.Close()
	_ = stdoutW.Close()
	_ = stderrW.Close()

	// Step 3: Bind Job Object while the child main thread is still CREATE_SUSPENDED.
	var jobHandle windows.Handle
	if opts.Layer2.enabled() {
		job, jerr := windows.CreateJobObject(nil, nil)
		if jerr != nil {
			_ = windows.TerminateProcess(pi.Process, 1)
			_ = windows.CloseHandle(pi.Thread)
			_ = windows.CloseHandle(pi.Process)
			_ = stdinW.Close()
			_ = stdoutR.Close()
			_ = stderrR.Close()
			return nil, fmt.Errorf("CreateJobObject: %w", jerr)
		}

		nprocLimit := opts.Layer2.NprocLimit
		if nprocLimit == 0 {
			nprocLimit = DefaultNprocLimit
		}
		if maxUint32 := uint64(^uint32(0)); nprocLimit > maxUint32 {
			nprocLimit = maxUint32
		}
		memLimit := resolveWindowsMemoryLimitBytes(opts.Layer2)
		jobMemLimit := opts.Layer2.JobMemoryLimitBytes
		if jobMemLimit == 0 {
			const maxUint64 = ^uint64(0)
			if memLimit > maxUint64/8 {
				jobMemLimit = maxUint64
			} else {
				jobMemLimit = memLimit * 8
			}
		}
		if maxPtr := uint64(^uintptr(0)); memLimit > maxPtr {
			memLimit = maxPtr
		}
		if maxPtr := uint64(^uintptr(0)); jobMemLimit > maxPtr {
			jobMemLimit = maxPtr
		}

		var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
			windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
			windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY |
			windows.JOB_OBJECT_LIMIT_JOB_MEMORY
		info.BasicLimitInformation.ActiveProcessLimit = uint32(nprocLimit)
		info.ProcessMemoryLimit = uintptr(memLimit)
		info.JobMemoryLimit = uintptr(jobMemLimit)

		if _, serr := windows.SetInformationJobObject(
			job,
			windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)),
			uint32(unsafe.Sizeof(info)),
		); serr != nil {
			_ = windows.CloseHandle(job)
			_ = windows.TerminateProcess(pi.Process, 1)
			_ = windows.CloseHandle(pi.Thread)
			_ = windows.CloseHandle(pi.Process)
			_ = stdinW.Close()
			_ = stdoutR.Close()
			_ = stderrR.Close()
			return nil, fmt.Errorf("SetInformationJobObject: %w", serr)
		}

		if aerr := windows.AssignProcessToJobObject(job, pi.Process); aerr != nil {
			_ = windows.CloseHandle(job)
			if opts.Layer2.RequireDirIsolation {
				_ = windows.TerminateProcess(pi.Process, 1)
				_ = windows.CloseHandle(pi.Thread)
				_ = windows.CloseHandle(pi.Process)
				_ = stdinW.Close()
				_ = stdoutR.Close()
				_ = stderrR.Close()
				return nil, fmt.Errorf("AssignProcessToJobObject failed with require_dir_isolation: %w", aerr)
			}
			fmt.Fprintf(stderrOut, "wardcage sandbox: warning: AssignProcessToJobObject failed (%v); continuing without job limits\n", aerr)
		} else {
			jobHandle = job
		}
	}

	// Step 4: ResumeThread -> close pi.Thread.
	if _, rerr := windows.ResumeThread(pi.Thread); rerr != nil {
		if jobHandle != 0 {
			_ = windows.TerminateJobObject(jobHandle, 1)
			_ = windows.CloseHandle(jobHandle)
		}
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stderrR.Close()
		return nil, fmt.Errorf("ResumeThread: %w", rerr)
	}
	_ = windows.CloseHandle(pi.Thread)

	mp := &ManagedProcess{
		pid:      int(pi.ProcessId),
		job:      jobHandle,
		proc:     pi.Process,
		waitDone: make(chan struct{}),
	}

	if opts.Stdin != nil {
		go func() {
			_, _ = io.Copy(stdinW, opts.Stdin)
			_ = stdinW.Close()
		}()
	} else {
		mp.stdin = stdinW
	}

	if opts.Stdout != nil {
		mp.drainWg.Add(1)
		go func() {
			defer mp.drainWg.Done()
			_, _ = io.Copy(opts.Stdout, stdoutR)
			_ = stdoutR.Close()
		}()
	} else {
		mp.stdout = stdoutR
	}

	mp.drainWg.Add(1)
	go func() {
		defer mp.drainWg.Done()
		_, _ = io.Copy(stderrOut, stderrR)
		_ = stderrR.Close()
	}()

	go func() {
		select {
		case <-ctx.Done():
			_ = mp.Kill()
		case <-mp.waitDone:
		}
	}()

	return mp, nil
}

func applySelfLayer2OS(_ Layer2Config, _ io.Writer) error {
	return nil
}

func runSelfLayer2ShimOS(_ []string) error {
	return errors.New("sandbox self-shim is only supported on Linux")
}
