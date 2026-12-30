//go:build windows

package main

import (
	"fmt"
	"unsafe"

	"github.com/yingzhongshuoqi/mcp-guard/internal/sandbox"
	"golang.org/x/sys/windows"
)

var (
	modKernel32DC             = windows.NewLazySystemDLL("kernel32.dll")
	procGetConsoleProcessList = modKernel32DC.NewProc("GetConsoleProcessList")

	modShell32DC      = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW = modShell32DC.NewProc("ShellExecuteW")
)

// defaultDetectExplorerDoubleClick reports true when this process was launched
// directly from Windows Explorer into its own brand-new standalone console
// (GetConsoleProcessList returns count == 1). Normal terminals (PowerShell,
// CMD, Windows Terminal) have count >= 2, and redirected/test processes return 0 or >= 2.
func defaultDetectExplorerDoubleClick() bool {
	if sandbox.IsTestBinary() {
		return false
	}
	if err := procGetConsoleProcessList.Find(); err != nil {
		return false
	}
	var pids [4]uint32
	count, _, _ := procGetConsoleProcessList.Call(
		uintptr(unsafe.Pointer(&pids[0])),
		uintptr(len(pids)),
	)
	return count == 1
}

// defaultOpenBrowserExplorer opens rawURL in the user's default browser via
// Win32 ShellExecuteW (SW_SHOWNORMAL) without spawning any cmd.exe popup.
func defaultOpenBrowserExplorer(rawURL string) error {
	if err := procShellExecuteW.Find(); err != nil {
		return fmt.Errorf("locate ShellExecuteW: %w", err)
	}
	verbPtr, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	urlPtr, err := windows.UTF16PtrFromString(rawURL)
	if err != nil {
		return err
	}
	r1, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(urlPtr)),
		0,
		0,
		uintptr(windows.SW_SHOWNORMAL),
	)
	if r1 <= 32 {
		return fmt.Errorf("ShellExecuteW failed (code %d): %w", r1, callErr)
	}
	return nil
}
