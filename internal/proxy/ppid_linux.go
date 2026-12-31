//go:build linux

package proxy

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func currentPPID() (int, error) {
	ppid := os.Getppid()
	if ppid <= 0 {
		return 0, fmt.Errorf("invalid parent pid %d", ppid)
	}
	return ppid, nil
}

// ParentProcessStartTime returns the Linux /proc/<ppid>/stat field 22 (starttime)
// as a decimal string.
func ParentProcessStartTime(ppid int) (string, error) {
	if ppid <= 0 {
		return "", fmt.Errorf("invalid ppid: %d", ppid)
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", ppid))
	if err != nil {
		return "", fmt.Errorf("read /proc/%d/stat: %w", ppid, err)
	}
	content := string(data)
	idx := strings.LastIndexByte(content, ')')
	if idx < 0 || idx+1 >= len(content) {
		return "", fmt.Errorf("malformed /proc/%d/stat", ppid)
	}
	// Field 2 ends at ')'. Field 3 (state) is fields[0], so field 22 (starttime) is fields[19].
	fields := strings.Fields(content[idx+1:])
	if len(fields) <= 19 {
		return "", fmt.Errorf("unexpected /proc/%d/stat field count: %d", ppid, len(fields))
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return "", fmt.Errorf("invalid starttime %q in /proc/%d/stat: %w", fields[19], ppid, err)
	}
	return fields[19], nil
}
