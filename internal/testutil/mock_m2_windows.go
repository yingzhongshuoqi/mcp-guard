//go:build windows

package testutil

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// ConfigureNoWindowCmd configures a child command on Windows to run without
// creating or flashing a console window.
func ConfigureNoWindowCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
}

const (
	fsctlSetReparsePoint   uint32 = 0x000900A4
	ioReparseTagMountPoint uint32 = 0xA0000003
)

func reserveVirtualMemory(size uint64) (uintptr, func(), error) {
	if size == 0 {
		return 0, func() {}, nil
	}
	maxPtr := ^uintptr(0)
	if size > uint64(maxPtr) {
		return 0, nil, fmt.Errorf("reserve size %d exceeds platform uintptr limit", size)
	}
	addr, err := windows.VirtualAlloc(0, uintptr(size), windows.MEM_RESERVE, windows.PAGE_NOACCESS)
	if err != nil || addr == 0 {
		return 0, nil, fmt.Errorf("windows.VirtualAlloc(%d, MEM_RESERVE): %w", size, err)
	}
	cleanup := func() {
		_ = windows.VirtualFree(addr, 0, windows.MEM_RELEASE)
	}
	return addr, cleanup, nil
}

func createSymlinkOrJunction(linkPath, targetPath string, preferJunction bool) error {
	if preferJunction {
		if st, err := os.Stat(targetPath); err == nil && st.IsDir() {
			return createJunctionWindows(linkPath, targetPath)
		}
	}

	if err := os.Symlink(targetPath, linkPath); err == nil {
		return nil
	} else {
		// On non-elevated Windows without Developer Mode, file/dir symlinks may fail
		// with ERROR_PRIVILEGE_NOT_HELD; fall back to NTFS Directory Junction if target is a dir.
		if st, stErr := os.Stat(targetPath); stErr == nil && st.IsDir() {
			return createJunctionWindows(linkPath, targetPath)
		}
		return err
	}
}

func createJunctionWindows(linkPath, targetDir string) error {
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return err
	}
	absTarget = filepath.Clean(absTarget)

	if err := os.Mkdir(linkPath, 0o755); err != nil {
		return err
	}

	p16, err := windows.UTF16PtrFromString(linkPath)
	if err != nil {
		_ = os.Remove(linkPath)
		return err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		_ = os.Remove(linkPath)
		return createJunctionFallbackCmd(linkPath, absTarget)
	}

	subName := `\??\` + absTarget
	printName := absTarget
	subUTF16 := utf16.Encode([]rune(subName))
	printUTF16 := utf16.Encode([]rune(printName))
	subBytes := uint16(len(subUTF16) * 2)
	printBytes := uint16(len(printUTF16) * 2)
	reparseDataLen := uint16(8) + subBytes + 2 + printBytes + 2

	buf := make([]byte, 8+int(reparseDataLen))
	binary.LittleEndian.PutUint32(buf[0:4], ioReparseTagMountPoint)
	binary.LittleEndian.PutUint16(buf[4:6], reparseDataLen)
	binary.LittleEndian.PutUint16(buf[6:8], 0)
	binary.LittleEndian.PutUint16(buf[8:10], 0)
	binary.LittleEndian.PutUint16(buf[10:12], subBytes)
	binary.LittleEndian.PutUint16(buf[12:14], subBytes+2)
	binary.LittleEndian.PutUint16(buf[14:16], printBytes)

	off := 16
	for _, u := range subUTF16 {
		binary.LittleEndian.PutUint16(buf[off:off+2], u)
		off += 2
	}
	off += 2 // NUL terminator
	for _, u := range printUTF16 {
		binary.LittleEndian.PutUint16(buf[off:off+2], u)
		off += 2
	}

	var bytesReturned uint32
	ioctlErr := windows.DeviceIoControl(
		h,
		fsctlSetReparsePoint,
		&buf[0],
		uint32(len(buf)),
		nil,
		0,
		&bytesReturned,
		nil,
	)
	_ = windows.CloseHandle(h)
	if ioctlErr != nil {
		_ = os.Remove(linkPath)
		return createJunctionFallbackCmd(linkPath, absTarget)
	}
	return nil
}

func createJunctionFallbackCmd(linkPath, absTarget string) error {
	cmd := exec.Command("cmd.exe", "/c", "mklink", "/J", linkPath, absTarget)
	ConfigureNoWindowCmd(cmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("mklink /J %q -> %q: %w (%s)", linkPath, absTarget, err, string(out))
	}
	return nil
}

func removeLinkOrDir(path string) error {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p16)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	// Never traverse into a reparse point (junction or symlink); delete only the link itself.
	if (attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attrs&windows.FILE_ATTRIBUTE_DIRECTORY) == 0 {
		return os.Remove(path)
	}
	return os.RemoveAll(path)
}
