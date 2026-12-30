//go:build !windows

package testutil

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// ProcessMetrics holds OS-level memory and open descriptor/handle metrics for a process.
type ProcessMetrics struct {
	RSSBytes uint64
	OpenFDs  int
}

// SampleProcessMetrics samples OS resident set size (RSS) bytes and open file descriptor count for pid.
func SampleProcessMetrics(pid int) (ProcessMetrics, error) {
	if pid <= 0 {
		return ProcessMetrics{}, fmt.Errorf("invalid pid %d", pid)
	}

	if runtime.GOOS == "linux" {
		return sampleLinuxProcessMetrics(pid)
	}
	return sampleBSDProcessMetrics(pid)
}

func sampleLinuxProcessMetrics(pid int) (ProcessMetrics, error) {
	pidStr := strconv.Itoa(pid)
	statusPath := filepath.Join("/proc", pidStr, "status")
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return ProcessMetrics{}, fmt.Errorf("read %s: %w", statusPath, err)
	}

	var rssBytes uint64
	foundRSS := false
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "State:") {
			stateVal := strings.TrimSpace(strings.TrimPrefix(line, "State:"))
			if strings.HasPrefix(stateVal, "Z") {
				return ProcessMetrics{}, fmt.Errorf("process pid=%d exited (zombie state %q)", pid, stateVal)
			}
			continue
		}
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "VmRSS:"))
		if len(fields) == 0 {
			return ProcessMetrics{}, fmt.Errorf("malformed VmRSS line in %s: %q", statusPath, line)
		}
		kb, perr := strconv.ParseUint(fields[0], 10, 64)
		if perr != nil {
			return ProcessMetrics{}, fmt.Errorf("parse VmRSS %q in %s: %w", fields[0], statusPath, perr)
		}
		rssBytes = kb * 1024
		foundRSS = true
		break
	}
	if !foundRSS {
		return ProcessMetrics{}, fmt.Errorf("VmRSS not found in %s", statusPath)
	}

	openFDs := -1
	fdPath := filepath.Join("/proc", pidStr, "fd")
	if entries, ferr := os.ReadDir(fdPath); ferr == nil {
		openFDs = len(entries)
	}

	return ProcessMetrics{
		RSSBytes: rssBytes,
		OpenFDs:  openFDs,
	}, nil
}

func sampleBSDProcessMetrics(pid int) (ProcessMetrics, error) {
	cmd := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid))
	ConfigureNoWindowCmd(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ProcessMetrics{}, fmt.Errorf("ps rss pid=%d: %w", pid, err)
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return ProcessMetrics{}, errors.New("ps returned empty rss")
	}
	kb, err := strconv.ParseUint(trimmed, 10, 64)
	if err != nil {
		return ProcessMetrics{}, fmt.Errorf("parse ps rss %q: %w", trimmed, err)
	}
	openFDs := -1
	fdPath := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	if entries, ferr := os.ReadDir(fdPath); ferr == nil {
		openFDs = len(entries)
	}
	return ProcessMetrics{
		RSSBytes: kb * 1024,
		OpenFDs:  openFDs,
	}, nil
}
