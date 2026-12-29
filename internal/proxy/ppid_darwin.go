//go:build darwin

package proxy

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

func currentPPID() (int, error) {
	ppid := os.Getppid()
	if ppid <= 0 {
		return 0, fmt.Errorf("invalid parent pid %d", ppid)
	}
	return ppid, nil
}

// ParentProcessStartTime returns the macOS process start timestamp from kern.proc.pid
// formatted as "<Sec>.<Usec>".
func ParentProcessStartTime(ppid int) (string, error) {
	if ppid <= 0 {
		return "", fmt.Errorf("invalid ppid: %d", ppid)
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", ppid)
	if err != nil {
		return "", fmt.Errorf("sysctl kern.proc.pid(%d): %w", ppid, err)
	}
	return fmt.Sprintf("%d.%06d", kp.Proc.P_starttime.Sec, kp.Proc.P_starttime.Usec), nil
}

type childProcHandle struct {
	pid  int
	pgid int
}

func configureChildCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func attachChildProcess(cmd *exec.Cmd) (*childProcHandle, error) {
	if cmd == nil || cmd.Process == nil {
		return nil, fmt.Errorf("child process not started")
	}
	pid := cmd.Process.Pid
	return &childProcHandle{
		pid:  pid,
		pgid: pid,
	}, nil
}

func (h *childProcHandle) PGID() int {
	if h == nil {
		return 0
	}
	return h.pgid
}

func (h *childProcHandle) Kill() error {
	if h == nil {
		return nil
	}
	var firstErr error
	if h.pgid > 0 {
		if err := syscall.Kill(-h.pgid, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
			firstErr = err
		}
	}
	if h.pid > 0 {
		if err := syscall.Kill(h.pid, syscall.SIGKILL); err != nil && err != syscall.ESRCH && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (h *childProcHandle) Close() error {
	return nil
}
