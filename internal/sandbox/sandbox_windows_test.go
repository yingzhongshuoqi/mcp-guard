//go:build windows

package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
	"golang.org/x/sys/windows"
)

const (
	fsctlSetReparsePoint   uint32 = 0x000900A4
	ioReparseTagMountPoint uint32 = 0xA0000003
)

func TestHelperSandboxWindowsProcess(t *testing.T) {
	mode := os.Getenv("MCP_GUARD_SANDBOX_HELPER")
	if mode == "" {
		return
	}
	switch mode {
	case "v8_reserve":
		const twoGiB = uintptr(2) << 30
		addr, err := windows.VirtualAlloc(0, twoGiB, windows.MEM_RESERVE, windows.PAGE_NOACCESS)
		if err != nil || addr == 0 {
			t.Fatalf("VirtualAlloc(2GiB MEM_RESERVE) failed: %v", err)
		}
		_ = windows.VirtualFree(addr, 0, windows.MEM_RELEASE)
		_, _ = os.Stdout.WriteString("V8_RESERVE_OK\n")
	case "spawn_grandchild":
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSandboxProcess$")
		cmd.Env = []string{"MCP_GUARD_SANDBOX_HELPER=sleep"}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: windows.CREATE_NO_WINDOW,
		}
		if err := cmd.Start(); err != nil {
			t.Fatalf("spawn grandchild: %v", err)
		}
		_, _ = os.Stdout.WriteString("GRANDCHILD_PID=" + strconv.Itoa(cmd.Process.Pid) + "\n")
		_ = cmd.Wait()
	}
	os.Exit(0)
}

func createJunctionWin32(linkPath, targetDir string) error {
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
		return err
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
		return ioctlErr
	}
	return nil
}

func removeLinkOrDirWin32(path string) error {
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
	if (attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attrs&windows.FILE_ATTRIBUTE_DIRECTORY) == 0 {
		return os.Remove(path)
	}
	return os.RemoveAll(path)
}

func createJunction(t *testing.T, linkPath, targetDir string) {
	t.Helper()
	if err := createJunctionWin32(linkPath, targetDir); err != nil {
		t.Fatalf("createJunctionWin32 %q -> %q failed: %v", linkPath, targetDir, err)
	}
}

func TestWindows_JunctionAndReparsePointBlockedWithoutTruncation(t *testing.T) {
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "secret.txt")
	const originalSecret = "DO_NOT_TRUNCATE_OR_LEAK"
	if err := os.WriteFile(secretPath, []byte(originalSecret), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	workspace := t.TempDir()
	roots := []string{workspace}

	juncDir := filepath.Join(workspace, "junc")
	createJunction(t, juncDir, outside)

	targetThroughJunc := filepath.Join(juncDir, "secret.txt")

	_, err := PreForwardCheck(roots, targetThroughJunc)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	_, err = ManagedReadFile(roots, targetThroughJunc, 1024)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	err = ManagedWriteFile(roots, targetThroughJunc, []byte("HACKED"), 0o600)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	// CRITICAL INVARIANT: Pre-check truncation hazard is completely prevented; secret.txt stays intact!
	got, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatalf("read secret: %v", err)
	}
	if string(got) != originalSecret {
		t.Fatalf("outside secret was truncated or overwritten! got=%q want=%q", string(got), originalSecret)
	}
}

func TestWindows_ConcurrentJunctionTOCTOURace(t *testing.T) {
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "target.txt")
	const originalSecret = "WINDOWS_OUTSIDE_SECRET"
	if err := os.WriteFile(secretPath, []byte(originalSecret), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	workspace := t.TempDir()
	roots := []string{workspace}
	subDir := filepath.Join(workspace, "sub")

	stop := make(chan struct{})
	var racerWg sync.WaitGroup
	racerWg.Add(1)
	go func() {
		defer racerWg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = removeLinkOrDirWin32(subDir)
			if i%2 == 0 {
				_ = createJunctionWin32(subDir, outside)
			} else {
				_ = os.MkdirAll(subDir, 0o755)
				_ = os.WriteFile(filepath.Join(subDir, "target.txt"), []byte("SAFE_LOCAL"), 0o600)
			}
		}
	}()

	target := filepath.Join(subDir, "target.txt")
	const attempts = 150
	for i := 0; i < attempts; i++ {
		data, err := ManagedReadFile(roots, target, 1024)
		if err == nil {
			if bytes.Contains(data, []byte(originalSecret)) {
				close(stop)
				racerWg.Wait()
				t.Fatalf("TOCTOU leak on attempt %d: read outside secret %q", i, string(data))
			}
		} else if pe, ok := protocol.AsProtocolError(err); ok && pe.Code != protocol.ErrPathTraversalOrSymlink {
			close(stop)
			racerWg.Wait()
			t.Fatalf("unexpected protocol error code %d: %v", pe.Code, err)
		}

		werr := ManagedWriteFile(roots, target, []byte("SAFE_WRITE"), 0o600)
		if werr != nil {
			if pe, ok := protocol.AsProtocolError(werr); ok && pe.Code != protocol.ErrPathTraversalOrSymlink {
				close(stop)
				racerWg.Wait()
				t.Fatalf("unexpected write protocol error code %d: %v", pe.Code, werr)
			}
		}
	}

	close(stop)
	racerWg.Wait()

	got, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatalf("read secret: %v", err)
	}
	if string(got) != originalSecret {
		t.Fatalf("outside secret was modified during TOCTOU race! got=%q", string(got))
	}
}

func TestWindows_ConcurrentParentJunctionCreateTOCTOURace(t *testing.T) {
	outside := t.TempDir()
	sentinelPath := filepath.Join(outside, "sentinel.txt")
	if err := os.WriteFile(sentinelPath, []byte("OUTSIDE_SENTINEL"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	workspace := t.TempDir()
	roots := []string{workspace}
	subDir := filepath.Join(workspace, "parent_race")
	nestedTarget := filepath.Join(subDir, "nested", "created.txt")

	stop := make(chan struct{})
	var racerWg sync.WaitGroup
	racerWg.Add(1)
	go func() {
		defer racerWg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = removeLinkOrDirWin32(subDir)
			if i%2 == 0 {
				_ = createJunctionWin32(subDir, outside)
			} else {
				_ = os.MkdirAll(subDir, 0o755)
			}
		}
	}()

	const attempts = 200
	for i := 0; i < attempts; i++ {
		werr := ManagedWriteFile(roots, nestedTarget, []byte("SHOULD_NOT_ESCAPE"), 0o600)
		if werr != nil {
			if pe, ok := protocol.AsProtocolError(werr); ok && pe.Code != protocol.ErrPathTraversalOrSymlink {
				close(stop)
				racerWg.Wait()
				t.Fatalf("unexpected write protocol error code %d: %v", pe.Code, werr)
			}
		}
	}

	close(stop)
	racerWg.Wait()

	// Verify nothing was created inside outside directory and sentinel was untouched.
	if _, err := os.Stat(filepath.Join(outside, "nested")); !os.IsNotExist(err) {
		t.Fatalf("escaped directory created inside outside root: err=%v", err)
	}
	got, err := os.ReadFile(sentinelPath)
	if err != nil || string(got) != "OUTSIDE_SENTINEL" {
		t.Fatalf("outside sentinel modified: got=%q err=%v", string(got), err)
	}
}

func TestWindows_JobObjectKillTreeAndRestrictedToken(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var out, errBuf syncBuf
	mp, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxWindowsProcess$"},
		Env:     []string{"MCP_GUARD_SANDBOX_HELPER=spawn_grandchild"},
		Stdout:  &out,
		Stderr:  &errBuf,
		Layer2: Layer2Config{
			WriteTokenFile: true,
		},
	})
	if err != nil {
		t.Fatalf("StartProcess(spawn_grandchild): %v", err)
	}
	defer func() { _ = mp.Close() }()

	deadline := time.Now().Add(5 * time.Second)
	var grandchildPID int
	for time.Now().Before(deadline) {
		s := out.String()
		if idx := strings.Index(s, "GRANDCHILD_PID="); idx >= 0 {
			line := strings.TrimSpace(s[idx+len("GRANDCHILD_PID="):])
			if nl := strings.IndexByte(line, '\n'); nl >= 0 {
				line = line[:nl]
			}
			grandchildPID, _ = strconv.Atoi(strings.TrimSpace(line))
			if grandchildPID > 0 {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if grandchildPID <= 0 {
		_ = mp.Kill()
		t.Fatalf("grandchild pid not observed; stdout=%q stderr=%q", out.String(), errBuf.String())
	}

	// Open handle to grandchild before Kill so we can verify termination even if PID is recycled.
	gcHandle, oerr := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(grandchildPID))
	if oerr != nil {
		_ = mp.Kill()
		t.Fatalf("OpenProcess(grandchild %d): %v", grandchildPID, oerr)
	}
	defer func() { _ = windows.CloseHandle(gcHandle) }()

	killStart := time.Now()
	if err := mp.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	_ = mp.Wait()
	elapsed := time.Since(killStart)
	if elapsed > 200*time.Millisecond {
		t.Fatalf("TerminateJobObject took too long: %v", elapsed)
	}

	ev, werr := windows.WaitForSingleObject(gcHandle, 500)
	if werr != nil || ev != windows.WAIT_OBJECT_0 {
		t.Fatalf("expected grandchild process %d to be terminated by JobObject, WaitForSingleObject=(%d, %v)", grandchildPID, ev, werr)
	}
	_ = unsafe.Sizeof(0)
}

func TestWindows_V8VirtualReserve(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var v8Out, v8Err syncBuf
	v8Proc, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxWindowsProcess$"},
		Env:     []string{"MCP_GUARD_SANDBOX_HELPER=v8_reserve"},
		Stdout:  &v8Out,
		Stderr:  &v8Err,
	})
	if err != nil {
		t.Fatalf("StartProcess(v8_reserve): %v", err)
	}
	if err := v8Proc.Wait(); err != nil {
		t.Fatalf("V8 2GiB virtual reserve failed under Layer 2: %v (stdout=%q stderr=%q)", err, v8Out.String(), v8Err.String())
	}
	_ = v8Proc.Close()
	if !strings.Contains(v8Out.String(), "V8_RESERVE_OK") {
		t.Fatalf("expected V8_RESERVE_OK, got stdout=%q stderr=%q", v8Out.String(), v8Err.String())
	}
}


func TestWindows_TrailingDotAndSpaceRejected(t *testing.T) {
	root := t.TempDir()
	roots := []string{root}

	cases := []string{
		filepath.Join(root, "secret.env."),
		filepath.Join(root, "secret.env "),
		filepath.Join(root, "sub ", "ok.txt"),
		filepath.Join(root, "sub.", "ok.txt"),
	}
	for _, tc := range cases {
		_, _, err := ValidateLocalPath(roots, tc)
		assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	}
}
