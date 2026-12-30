//go:build windows

package testutil

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ProcessMetrics holds OS-level memory and open descriptor/handle metrics for a process.
type ProcessMetrics struct {
	RSSBytes uint64
	OpenFDs  int
}

type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

var (
	rssKernel32DLL               = windows.NewLazySystemDLL("kernel32.dll")
	rssPsapiDLL                  = windows.NewLazySystemDLL("psapi.dll")
	procK32GetProcessMemoryInfo  = rssKernel32DLL.NewProc("K32GetProcessMemoryInfo")
	procPsapiGetProcessMemoryInfo = rssPsapiDLL.NewProc("GetProcessMemoryInfo")
	procGetProcessHandleCount    = rssKernel32DLL.NewProc("GetProcessHandleCount")
)

// SampleProcessMetrics samples OS working-set RSS bytes and open handle count for pid.
func SampleProcessMetrics(pid int) (ProcessMetrics, error) {
	if pid <= 0 {
		return ProcessMetrics{}, fmt.Errorf("invalid pid %d", pid)
	}

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		h, err = windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
		if err != nil {
			return ProcessMetrics{}, fmt.Errorf("OpenProcess(pid=%d): %w", pid, err)
		}
	}
	defer func() { _ = windows.CloseHandle(h) }()

	const stillActive uint32 = 259 // STILL_ACTIVE
	var exitCode uint32
	if gerr := windows.GetExitCodeProcess(h, &exitCode); gerr != nil {
		return ProcessMetrics{}, fmt.Errorf("GetExitCodeProcess(pid=%d): %w", pid, gerr)
	}
	if exitCode != stillActive {
		return ProcessMetrics{}, fmt.Errorf("process pid=%d exited (code=%d)", pid, exitCode)
	}

	var pmc processMemoryCounters
	pmc.CB = uint32(unsafe.Sizeof(pmc))

	var memErr error
	if err := procK32GetProcessMemoryInfo.Find(); err == nil {
		r1, _, callErr := procK32GetProcessMemoryInfo.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&pmc)),
			uintptr(pmc.CB),
		)
		if r1 == 0 {
			memErr = callErr
		}
	} else {
		memErr = err
	}

	if memErr != nil {
		if err := procPsapiGetProcessMemoryInfo.Find(); err != nil {
			return ProcessMetrics{}, fmt.Errorf("GetProcessMemoryInfo(pid=%d): k32=%v psapi=%w", pid, memErr, err)
		}
		r1, _, callErr := procPsapiGetProcessMemoryInfo.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&pmc)),
			uintptr(pmc.CB),
		)
		if r1 == 0 {
			return ProcessMetrics{}, fmt.Errorf("GetProcessMemoryInfo(pid=%d): %w", pid, callErr)
		}
	}

	var handleCount uint32
	if err := procGetProcessHandleCount.Find(); err != nil {
		return ProcessMetrics{}, fmt.Errorf("GetProcessHandleCount(pid=%d): %w", pid, err)
	}
	r1, _, callErr := procGetProcessHandleCount.Call(uintptr(h), uintptr(unsafe.Pointer(&handleCount)))
	if r1 == 0 {
		if callErr != nil && !errors.Is(callErr, windows.ERROR_SUCCESS) {
			return ProcessMetrics{}, fmt.Errorf("GetProcessHandleCount(pid=%d): %w", pid, callErr)
		}
		return ProcessMetrics{}, fmt.Errorf("GetProcessHandleCount(pid=%d) failed", pid)
	}

	return ProcessMetrics{
		RSSBytes: uint64(pmc.WorkingSetSize),
		OpenFDs:  int(handleCount),
	}, nil
}
