//go:build windows

package daemon

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func processCreationTime(pid int) (uint64, bool) {
	if pid <= 0 {
		return 0, false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return 0, false
	}
	defer func() { _ = windows.CloseHandle(h) }()

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0, false
	}
	return uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime), true
}

func newParentLookup() func(int) (int, bool) {
	ppidMap, err := snapshotProcesses()
	if err != nil {
		return func(int) (int, bool) { return 0, false }
	}
	ctCache := make(map[int]uint64, 16)
	ctKnown := make(map[int]bool, 16)
	getCT := func(pid int) (uint64, bool) {
		if ok, hit := ctKnown[pid]; hit {
			return ctCache[pid], ok
		}
		ct, ok := processCreationTime(pid)
		ctCache[pid] = ct
		ctKnown[pid] = ok
		return ct, ok
	}
	return func(pid int) (int, bool) {
		ppid, ok := ppidMap[pid]
		if !ok || ppid <= 0 {
			return 0, false
		}
		// Windows never reparents orphans when a parent exits, so ParentProcessID can
		// point to a newer unrelated process that recycled the exited parent's PID.
		// A true parent must have CreationTime <= child's CreationTime.
		if childCT, cOK := getCT(pid); cOK {
			if parentCT, pOK := getCT(ppid); pOK && parentCT > childCT {
				return 0, false
			}
		}
		return ppid, true
	}
}

func snapshotProcesses() (map[int]int, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(snap) }()

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))

	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, err
	}

	ppids := make(map[int]int, 128)
	for {
		pid := int(entry.ProcessID)
		ppid := int(entry.ParentProcessID)
		if pid > 0 {
			ppids[pid] = ppid
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				break
			}
			return ppids, err
		}
	}
	return ppids, nil
}

func killProcessTree(pid, pgid int) error {
	if pid <= 0 && pgid <= 0 {
		return nil
	}

	selfPID := os.Getpid()
	roots := make([]int, 0, 2)
	if pid > 0 && pid != selfPID {
		roots = append(roots, pid)
	}
	if pgid > 0 && pgid != pid && pgid != selfPID {
		roots = append(roots, pgid)
	}
	if len(roots) == 0 {
		return nil
	}

	var firstErr error
	// Two fast passes ensure any child spawned right before root termination is also caught.
	for pass := 0; pass < 2; pass++ {
		ppids, err := snapshotProcesses()
		if err != nil && firstErr == nil {
			firstErr = err
		}
		descendants := collectDescendants(roots, ppids)
		if pass == 1 && len(descendants) == 0 {
			break
		}

		// Filter out stale/recycled PIDs: a true descendant cannot predate its root ancestor.
		var minRootCT uint64
		for _, r := range roots {
			if ct, ok := processCreationTime(r); ok && (minRootCT == 0 || ct < minRootCT) {
				minRootCT = ct
			}
		}

		// Terminate bottom-up (deepest descendants first, then roots).
		for i := len(descendants) - 1; i >= 0; i-- {
			d := descendants[i]
			if d > 0 && d != selfPID {
				if minRootCT > 0 {
					if dCT, ok := processCreationTime(d); ok && dCT < minRootCT {
						continue
					}
				}
				if terr := terminateWindowsPID(d); terr != nil && firstErr == nil {
					firstErr = terr
				}
			}
		}
		if pass == 0 {
			for _, r := range roots {
				if terr := terminateWindowsPID(r); terr != nil && firstErr == nil {
					firstErr = terr
				}
			}
		}
	}
	return firstErr
}

func terminateWindowsPID(pid int) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		// Process may have already exited.
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	if err := windows.TerminateProcess(h, 1); err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			// May already be in terminating state; check exit code if needed.
			var code uint32
			if gerr := windows.GetExitCodeProcess(h, &code); gerr == nil && code != 259 {
				return nil
			}
		}
		return err
	}
	return nil
}
