//go:build darwin

package daemon

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func newParentLookup() func(int) (int, bool) {
	return newCachedParentLookup(parentPID)
}

func parentPID(pid int) (int, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid pid %d", pid)
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, err
	}
	return int(kp.Eproc.Ppid), nil
}

func listAllProcPPIDs() map[int]int {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all", 0)
	if err != nil {
		return nil
	}
	ppids := make(map[int]int, len(procs))
	for i := range procs {
		pid := int(procs[i].Proc.P_pid)
		ppid := int(procs[i].Eproc.Ppid)
		if pid > 0 && ppid > 0 {
			ppids[pid] = ppid
		}
	}
	return ppids
}

func killProcessTree(pid, pgid int) error {
	if pid <= 0 && pgid <= 0 {
		return nil
	}

	selfPID := os.Getpid()
	selfPGID := unix.Getpgrp()

	roots := make([]int, 0, 2)
	if pid > 1 && pid != selfPID {
		roots = append(roots, pid)
	}
	if pgid > 1 && pgid != pid && pgid != selfPID {
		roots = append(roots, pgid)
	}
	descendants := collectDescendants(roots, listAllProcPPIDs())

	var firstErr error
	recordErr := func(err error) {
		if err != nil && !errors.Is(err, unix.ESRCH) && firstErr == nil {
			firstErr = err
		}
	}

	if pgid > 1 && pgid != selfPGID {
		recordErr(unix.Kill(-pgid, unix.SIGKILL))
	}
	if pid > 1 && pid != selfPID && pid != selfPGID {
		recordErr(unix.Kill(-pid, unix.SIGKILL))
	}
	if pid > 1 && pid != selfPID {
		recordErr(unix.Kill(pid, unix.SIGKILL))
	}
	for i := len(descendants) - 1; i >= 0; i-- {
		d := descendants[i]
		if d > 1 && d != selfPID {
			recordErr(unix.Kill(d, unix.SIGKILL))
		}
	}
	return firstErr
}
