package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strconv"
)

// DeriveSessionID deterministically computes the unified 64-char hex session_id.
//
// Priority 1: explicit sessionKey -> SHA256("explicit:" + sessionKey).
// Priority 2: STDIO fallback -> SHA256(filepath.Clean(workspaceRoot) + "|" + strconv.Itoa(ppid) + "|" + ppidStartTime).
func DeriveSessionID(sessionKey string, workspaceRoot string, ppid int, ppidStartTime string) string {
	var raw string
	if sessionKey != "" {
		raw = "explicit:" + sessionKey
	} else {
		cleanRoot := filepath.Clean(workspaceRoot)
		raw = cleanRoot + "|" + strconv.Itoa(ppid) + "|" + ppidStartTime
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// DeriveCurrentSessionID derives the deterministic session_id for the current process.
// When sessionKey is non-empty, Priority 1 is used without inspecting the parent process.
// Otherwise, it inspects the OS parent process PID and start time (Priority 2).
func DeriveCurrentSessionID(sessionKey, workspaceRoot string) (string, error) {
	if sessionKey != "" {
		return DeriveSessionID(sessionKey, workspaceRoot, 0, ""), nil
	}
	ppid, err := currentPPID()
	if err != nil {
		return "", err
	}
	startTime, err := ParentProcessStartTime(ppid)
	if err != nil {
		return "", fmt.Errorf("resolve parent process start time (ppid=%d): %w", ppid, err)
	}
	return DeriveSessionID("", workspaceRoot, ppid, startTime), nil
}
