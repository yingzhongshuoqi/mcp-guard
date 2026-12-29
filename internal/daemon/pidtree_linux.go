//go:build linux

package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func newParentLookup() func(int) (int, bool) {
	return newCachedParentLookup(parentPID)
}

func parentPID(pid int) (int, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid pid %d", pid)
	}
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, err
	}
	return parseProcStatPPID(data)
}

// parseProcStatPPID parses field 4 (ppid) from /proc/<pid>/stat,
// handling process names containing spaces or parentheses by locating the last ')'.
func parseProcStatPPID(data []byte) (int, error) {
	idx := bytes.LastIndexByte(data, ')')
	if idx < 0 || idx+1 >= len(data) {
		return 0, errors.New("malformed /proc stat line: missing ')'")
	}
	fields := strings.Fields(string(data[idx+1:]))
	if len(fields) < 2 {
		return 0, errors.New("malformed /proc stat line: missing ppid field")
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, fmt.Errorf("parse ppid: %w", err)
	}
	return ppid, nil
}

func listAllProcPPIDs() map[int]int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	ppids := make(map[int]int, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		ppid, err := parentPID(pid)
		if err == nil && ppid > 0 {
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

	// Snapshot descendants before terminating the root so reparenting cannot hide children.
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
