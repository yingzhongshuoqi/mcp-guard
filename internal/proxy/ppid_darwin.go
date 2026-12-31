//go:build darwin

package proxy

import (
	"fmt"
	"os"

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
