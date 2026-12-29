//go:build windows

package proxy

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func currentPPID() (int, error) {
	ppid := os.Getppid()
	if ppid <= 0 {
		return 0, fmt.Errorf("invalid parent pid %d", ppid)
	}
	return ppid, nil
}

// ParentProcessStartTime returns the Windows process creation time from GetProcessTimes
// formatted as "<HighDateTime>:<LowDateTime>".
func ParentProcessStartTime(ppid int) (string, error) {
	if ppid <= 0 {
		return "", fmt.Errorf("invalid ppid: %d", ppid)
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(ppid))
	if err != nil {
		return "", fmt.Errorf("OpenProcess(%d): %w", ppid, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return "", fmt.Errorf("GetProcessTimes(%d): %w", ppid, err)
	}
	return fmt.Sprintf("%d:%d", creation.HighDateTime, creation.LowDateTime), nil
}

type childProcHandle struct {
	mu   sync.Mutex
	pid  int
	job  windows.Handle
	proc *os.Process
}

func configureChildCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_NO_WINDOW,
	}
}

func attachChildProcess(cmd *exec.Cmd) (*childProcHandle, error) {
	if cmd == nil || cmd.Process == nil {
		return nil, fmt.Errorf("child process not started")
	}
	h := &childProcHandle{
		pid:  cmd.Process.Pid,
		proc: cmd.Process,
	}

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return h, nil
	}

	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return h, nil
	}

	procHandle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return h, nil
	}
	defer func() { _ = windows.CloseHandle(procHandle) }()

	if err := windows.AssignProcessToJobObject(job, procHandle); err != nil {
		_ = windows.CloseHandle(job)
		return h, nil
	}

	h.job = job
	return h, nil
}

func (h *childProcHandle) PGID() int {
	if h == nil {
		return 0
	}
	return h.pid
}

func (h *childProcHandle) Kill() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	job := h.job
	h.job = 0
	proc := h.proc
	h.mu.Unlock()

	var firstErr error
	hadJob := job != 0
	if hadJob {
		if err := windows.TerminateJobObject(job, 1); err != nil {
			firstErr = err
		}
		_ = windows.CloseHandle(job)
	}
	if proc != nil {
		if err := proc.Kill(); err != nil && firstErr == nil {
			// Ignore already-exited errors when TerminateJobObject already terminated the process.
			if hadJob {
				return nil
			}
			firstErr = err
		}
	}
	return firstErr
}

func (h *childProcHandle) Close() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	job := h.job
	h.job = 0
	h.mu.Unlock()
	if job != 0 {
		return windows.CloseHandle(job)
	}
	return nil
}
