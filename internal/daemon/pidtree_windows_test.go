//go:build windows

package daemon

import (
	"os"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsProcessCreationTimeAndParentOrder(t *testing.T) {
	selfPID := os.Getpid()
	selfCT, ok := processCreationTime(selfPID)
	if !ok || selfCT == 0 {
		t.Fatalf("expected valid creation time for current process %d, got (%d, %v)", selfPID, selfCT, ok)
	}

	// Spawn a short-lived child process; its creation time must be >= parent's creation time.
	cmd := exec.Command("cmd.exe", "/c", "ping", "-n", "3", "127.0.0.1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child process: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	childCT, ok := processCreationTime(cmd.Process.Pid)
	if !ok || childCT == 0 {
		t.Fatalf("expected valid creation time for child pid %d", cmd.Process.Pid)
	}
	if childCT < selfCT {
		t.Fatalf("expected child creation time (%d) >= parent creation time (%d)", childCT, selfCT)
	}

	// Verify parent lookup validates our real parent-child edge.
	lookup := newParentLookup()
	ppid, ok := lookup(cmd.Process.Pid)
	if !ok || ppid != selfPID {
		t.Fatalf("newParentLookup(child=%d) = (%d, %v), want (%d, true)", cmd.Process.Pid, ppid, ok, selfPID)
	}
}
