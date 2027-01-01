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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"golang.org/x/sys/windows"
)

const (
	fsctlSetReparsePoint   uint32 = 0x000900A4
	ioReparseTagMountPoint uint32 = 0xA0000003
)

func TestHelperSandboxWindowsProcess(t *testing.T) {
	mode := os.Getenv("WARDCAGE_SANDBOX_HELPER")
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
		cmd.Env = []string{"WARDCAGE_SANDBOX_HELPER=sleep"}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: windows.CREATE_NO_WINDOW,
		}
		if err := cmd.Start(); err != nil {
			t.Fatalf("spawn grandchild: %v", err)
		}
		_, _ = os.Stdout.WriteString("GRANDCHILD_PID=" + strconv.Itoa(cmd.Process.Pid) + "\n")
		_ = cmd.Wait()
	case "check_low_il":
		var tok windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
			t.Fatalf("OpenProcessToken: %v", err)
		}
		defer func() { _ = tok.Close() }()
		buf := make([]uintptr, 32)
		byteLen := uint32(len(buf)) * uint32(unsafe.Sizeof(uintptr(0)))
		var n uint32
		if err := windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&buf[0])), byteLen, &n); err != nil {
			t.Fatalf("GetTokenInformation(TokenIntegrityLevel): %v", err)
		}
		tml := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
		if tml.Label.Sid == nil {
			t.Fatal("TokenIntegrityLevel returned nil SID")
		}
		ilSID := tml.Label.Sid.String()
		runtime.KeepAlive(buf)
		_, _ = os.Stdout.WriteString("IL_SID=" + ilSID + "\n")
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
		Env:     []string{"WARDCAGE_SANDBOX_HELPER=spawn_grandchild"},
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
		Env:     []string{"WARDCAGE_SANDBOX_HELPER=v8_reserve"},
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

func TestWindows_IntraWorkspaceReparseAllowedAndBatchExec(t *testing.T) {
	ws := t.TempDir()
	outside := t.TempDir()
	roots := []string{ws}

	realDir := filepath.Join(ws, "real_pkg")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "index.js"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Intra-workspace junction (simulating pnpm node_modules link).
	intraJunc := filepath.Join(ws, "node_modules_pkg")
	createJunction(t, intraJunc, realDir)

	// Strict PreForwardCheck still rejects intra-workspace junction.
	_, err := PreForwardCheck(roots, filepath.Join(intraJunc, "index.js"))
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	// PreForwardCheckWithOptions(AllowIntraWorkspaceSymlinks: true) allows intra-workspace target.
	resolved, err := PreForwardCheckWithOptions(roots, filepath.Join(intraJunc, "index.js"), PathCheckOptions{
		AllowIntraWorkspaceSymlinks: true,
	})
	if err != nil {
		t.Fatalf("expected intra-workspace junction to pass when allowed: %v", err)
	}
	if !strings.Contains(strings.ToLower(resolved), "real_pkg") {
		t.Fatalf("expected canonical resolved path in real_pkg, got %q", resolved)
	}

	// Escaping junction pointing outside workspace MUST STILL fail with -32015!
	outsideJunc := filepath.Join(ws, "escape_junc")
	createJunction(t, outsideJunc, outside)
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = PreForwardCheckWithOptions(roots, filepath.Join(outsideJunc, "secret.txt"), PathCheckOptions{
		AllowIntraWorkspaceSymlinks: true,
	})
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	// Junction pointing to .git/hooks inside workspace MUST STILL fail when BlockSensitiveWrites=true!
	gitHooksDir := filepath.Join(ws, ".git", "hooks")
	if err := os.MkdirAll(gitHooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hookJunc := filepath.Join(ws, "innocent_dir")
	createJunction(t, hookJunc, gitHooksDir)
	_, err = PreForwardCheckWithOptions(roots, filepath.Join(hookJunc, "pre-commit"), PathCheckOptions{
		AllowIntraWorkspaceSymlinks: true,
		BlockSensitiveWrites:       true,
	})
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	// Execute a real .cmd batch script via StartProcess (verifies COMSPEC /d /s /c + JobObject + CREATE_NO_WINDOW).
	cmdDir := t.TempDir()
	batchPath := filepath.Join(cmdDir, "hello batch.cmd")
	if err := os.WriteFile(batchPath, []byte("@echo off\r\necho BATCH_ARG=%~1\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr syncBuf
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mp, err := StartProcess(ctx, ProcessOptions{
		Command: batchPath,
		Args:    []string{"hello world"},
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil {
		t.Fatalf("StartProcess(.cmd) failed: %v", err)
	}
	if err := mp.Wait(); err != nil {
		t.Fatalf("batch Wait failed: %v (stderr=%q)", err, stderr.String())
	}
	_ = mp.Close()
	if !strings.Contains(stdout.String(), "BATCH_ARG=hello world") {
		t.Fatalf("expected BATCH_ARG=hello world, got stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	// Verify ConfigureNoWindowCmd sets HideWindow and CREATE_NO_WINDOW cleanly.
	dummyCmd := exec.Command("cmd.exe", "/c", "echo", "ok")
	ConfigureNoWindowCmd(dummyCmd)
	if dummyCmd.SysProcAttr == nil || !dummyCmd.SysProcAttr.HideWindow || (dummyCmd.SysProcAttr.CreationFlags&windows.CREATE_NO_WINDOW) == 0 {
		t.Fatalf("ConfigureNoWindowCmd did not apply HideWindow + CREATE_NO_WINDOW: %+v", dummyCmd.SysProcAttr)
	}
}

func TestWindows_BatchSecurityValidationAndNoInjection(t *testing.T) {
	t.Setenv("COMSPEC", `C:\Windows\System32\cmd.exe`)

	// Safe batch command + args include /v:off and quote without \" escaping.
	exe, cmdArgs, isBatch, err := ResolveWindowsCmdWrapper(`C:\Program Files\nodejs\npx.cmd`, []string{"-y", "@org/pkg", "foo&bar"})
	if err != nil || !isBatch || exe != `C:\Windows\System32\cmd.exe` {
		t.Fatalf("ResolveWindowsCmdWrapper failed: exe=%q args=%v isBatch=%v err=%v", exe, cmdArgs, isBatch, err)
	}
	if len(cmdArgs) != 5 || cmdArgs[0] != "/d" || cmdArgs[1] != "/s" || cmdArgs[2] != "/v:off" || cmdArgs[3] != "/c" {
		t.Fatalf("expected /d /s /v:off /c args, got %v", cmdArgs)
	}
	if !strings.Contains(cmdArgs[4], `"C:\Program Files\nodejs\npx.cmd"`) || !strings.Contains(cmdArgs[4], `"foo&bar"`) {
		t.Fatalf("unexpected inner batch command: %q", cmdArgs[4])
	}

	cmdLine, err := ComposeWindowsBatchCommandLine(`C:\Windows\System32\cmd.exe`, `C:\Program Files\nodejs\npx.cmd`, []string{"-y", "foo&bar"})
	if err != nil {
		t.Fatalf("ComposeWindowsBatchCommandLine failed: %v", err)
	}
	if !strings.Contains(cmdLine, "/d /s /v:off /c ") {
		t.Fatalf("expected /d /s /v:off /c in command line, got %q", cmdLine)
	}
	if strings.Contains(cmdLine, `\"`) {
		t.Fatalf("command line must not contain \\\" escaping: %q", cmdLine)
	}
	if !strings.Contains(cmdLine, `"C:\Program Files\nodejs\npx.cmd" -y "foo&bar"`) {
		t.Fatalf("unexpected composed command line: %q", cmdLine)
	}

	// Reject dangerous characters in batch command path, arguments, and COMSPEC.
	unsafeInputs := []string{
		`foo"&calc.exe`,
		`%OS%`,
		`!OS!`,
		"bad\rcmd",
		"bad\ncmd",
		"bad\x00cmd",
	}
	for _, bad := range unsafeInputs {
		if _, _, _, err := ResolveWindowsCmdWrapper(`C:\tools\run.bat`, []string{bad}); err == nil {
			t.Fatalf("ResolveWindowsCmdWrapper accepted unsafe arg %q", bad)
		}
		if _, _, _, err := ResolveWindowsCmdWrapper(`C:\tools\`+bad+`.cmd`, nil); err == nil {
			t.Fatalf("ResolveWindowsCmdWrapper accepted unsafe cmd %q", bad)
		}
		if _, err := ComposeWindowsBatchCommandLine(`C:\Windows\System32\cmd.exe`, `C:\tools\run.bat`, []string{bad}); err == nil {
			t.Fatalf("ComposeWindowsBatchCommandLine accepted unsafe arg %q", bad)
		}
		if _, err := ComposeWindowsBatchCommandLine(`C:\Windows\System32\cmd.exe`, `C:\tools\`+bad+`.cmd`, nil); err == nil {
			t.Fatalf("ComposeWindowsBatchCommandLine accepted unsafe cmd %q", bad)
		}
		if _, err := ComposeWindowsBatchCommandLine(bad, `C:\tools\run.bat`, nil); err == nil {
			t.Fatalf("ComposeWindowsBatchCommandLine accepted unsafe comspec %q", bad)
		}
	}

	// End-to-end StartProcess fail-closed check: marker file must never be created.
	ws := t.TempDir()
	batchPath := filepath.Join(ws, "safe echo.cmd")
	if err := os.WriteFile(batchPath, []byte("@echo off\r\necho %~1\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(ws, "pwned.txt")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, badArg := range []string{`foo"&echo PWNED>` + markerPath, `%OS%`, `!OS!`, "a\rb", "a\nb", "a\x00b"} {
		if _, err := StartProcess(ctx, ProcessOptions{
			Command: batchPath,
			Args:    []string{badArg},
		}); err == nil {
			t.Fatalf("StartProcess(.cmd) accepted unsafe arg %q", badArg)
		}
	}
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("command injection marker file exists: err=%v", err)
	}
}

func TestWindows_LowILRestrictedTokenAndJobMemoryLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var out, errBuf syncBuf
	mp, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxWindowsProcess$"},
		Env:     []string{"WARDCAGE_SANDBOX_HELPER=check_low_il"},
		Stdout:  &out,
		Stderr:  &errBuf,
		Layer2: Layer2Config{
			WriteTokenFile:      true,
			RequireDirIsolation: true,
			LowIntegrity:        true,
			MemoryLimitBytes:    256 * 1024 * 1024,
		},
	})
	if err != nil {
		t.Fatalf("StartProcess(check_low_il): %v", err)
	}
	if err := mp.Wait(); err != nil {
		t.Fatalf("check_low_il failed: %v (stdout=%q stderr=%q)", err, out.String(), errBuf.String())
	}
	_ = mp.Close()
	if !strings.Contains(out.String(), "IL_SID=S-1-16-4096") {
		t.Fatalf("expected Low Integrity Level S-1-16-4096, got stdout=%q stderr=%q", out.String(), errBuf.String())
	}

	// Verify V8 2GiB MEM_RESERVE still succeeds under JOB_OBJECT_LIMIT_JOB_MEMORY + Low IL.
	var v8Out, v8Err syncBuf
	v8Proc, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxWindowsProcess$"},
		Env:     []string{"WARDCAGE_SANDBOX_HELPER=v8_reserve"},
		Stdout:  &v8Out,
		Stderr:  &v8Err,
		Layer2: Layer2Config{
			WriteTokenFile:      true,
			RequireDirIsolation: true,
			LowIntegrity:        true,
			MemoryLimitBytes:    256 * 1024 * 1024,
		},
	})
	if err != nil {
		t.Fatalf("StartProcess(v8_reserve + require_dir_isolation): %v", err)
	}
	if err := v8Proc.Wait(); err != nil {
		t.Fatalf("v8_reserve under JOB_OBJECT_LIMIT_JOB_MEMORY failed: %v (stdout=%q stderr=%q)", err, v8Out.String(), v8Err.String())
	}
	_ = v8Proc.Close()
	if !strings.Contains(v8Out.String(), "V8_RESERVE_OK") {
		t.Fatalf("expected V8_RESERVE_OK, got stdout=%q stderr=%q", v8Out.String(), v8Err.String())
	}

	// Verify setTokenLowIntegrityLevel fails closed on invalid token.
	if err := setTokenLowIntegrityLevel(0); err == nil {
		t.Fatal("expected setTokenLowIntegrityLevel(0) to fail")
	}
}

func TestWindows_DefaultMediumIL_MemoryLimitMB_And_Hardlinks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. 默认 LowIntegrity=false 时维持 Medium IL (S-1-16-8192) 且 Job 默认内存上限为 1024 MiB。
	var out, errBuf syncBuf
	mp, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxWindowsProcess$"},
		Env:     []string{"WARDCAGE_SANDBOX_HELPER=check_low_il"},
		Stdout:  &out,
		Stderr:  &errBuf,
		Layer2: Layer2Config{
			WriteTokenFile:      true,
			RequireDirIsolation: true,
		},
	})
	if err != nil {
		t.Fatalf("StartProcess(default medium IL): %v", err)
	}
	if mp.job == 0 {
		_ = mp.Kill()
		_ = mp.Wait()
		_ = mp.Close()
		t.Fatal("expected non-zero JobObject handle")
	}

	var jobInfo windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	var retLen uint32
	procQueryJob := kernel32DLL.NewProc("QueryInformationJobObject")
	r1, _, qerr := procQueryJob.Call(
		uintptr(mp.job),
		uintptr(windows.JobObjectExtendedLimitInformation),
		uintptr(unsafe.Pointer(&jobInfo)),
		uintptr(unsafe.Sizeof(jobInfo)),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r1 == 0 {
		_ = mp.Kill()
		_ = mp.Wait()
		_ = mp.Close()
		t.Fatalf("QueryInformationJobObject failed: %v", qerr)
	}
	if uint64(jobInfo.ProcessMemoryLimit) != DefaultWindowsMemoryLimitBytes {
		_ = mp.Kill()
		_ = mp.Wait()
		_ = mp.Close()
		t.Fatalf("default Windows ProcessMemoryLimit = %d, want %d (1024 MiB)", jobInfo.ProcessMemoryLimit, DefaultWindowsMemoryLimitBytes)
	}

	if err := mp.Wait(); err != nil {
		t.Fatalf("default medium IL wait failed: %v (stdout=%q stderr=%q)", err, out.String(), errBuf.String())
	}
	_ = mp.Close()
	if !strings.Contains(out.String(), "IL_SID=S-1-16-8192") {
		t.Fatalf("expected Medium IL S-1-16-8192 when LowIntegrity=false, got stdout=%q stderr=%q", out.String(), errBuf.String())
	}

	// 2. 验证 MemoryLimitMB 换算与溢出钳位。
	if got := resolveWindowsMemoryLimitBytes(Layer2Config{MemoryLimitMB: 256}); got != 256*1024*1024 {
		t.Fatalf("resolveWindowsMemoryLimitBytes(256MB) = %d, want %d", got, 256*1024*1024)
	}
	if got := resolveWindowsMemoryLimitBytes(Layer2Config{MemoryLimitBytes: 128 * 1024 * 1024, MemoryLimitMB: 256}); got != 128*1024*1024 {
		t.Fatalf("MemoryLimitBytes should take precedence over MemoryLimitMB: got %d", got)
	}
	if got := resolveWindowsMemoryLimitBytes(Layer2Config{MemoryLimitMB: int(^uint(0) >> 1)}); got != ^uint64(0) {
		t.Fatalf("expected overflow clamp to ^uint64(0), got %d", got)
	}

	// 3. 验证 Windows NTFS FindFirstFileNameW/FindNextFileNameW 硬链接分级校验。
	ws := t.TempDir()
	outside := t.TempDir()
	roots := []string{ws}

	intraOrig := filepath.Join(ws, "orig.txt")
	if err := os.WriteFile(intraOrig, []byte("INTRA_OK"), 0o600); err != nil {
		t.Fatal(err)
	}
	intraLink := filepath.Join(ws, "intra_link.txt")
	if err := os.Link(intraOrig, intraLink); err != nil {
		t.Skipf("os.Link unsupported: %v", err)
	}

	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("OUTSIDE_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	crossLink := filepath.Join(ws, "cross_link.txt")
	if err := os.Link(outsideFile, crossLink); err != nil {
		t.Skipf("os.Link cross-dir unsupported: %v", err)
	}

	// 未开启 AllowIntraWorkspaceHardlinks 时，工作区内硬链接仍拒绝。
	if _, err := ManagedReadFile(roots, intraLink, 1024); err == nil {
		t.Fatal("ManagedReadFile must still reject intra-workspace hardlinks")
	}
	if _, err := PreForwardCheckWithOptions(roots, intraLink, PathCheckOptions{}); err == nil {
		t.Fatal("PreForwardCheckWithOptions without AllowIntraWorkspaceHardlinks must reject hardlinks")
	}

	// 开启 AllowIntraWorkspaceHardlinks 且只读时，全部硬链接在工作区内 -> 放行；跨工作区硬链接 -> 拒绝。
	readOpts := PathCheckOptions{AllowIntraWorkspaceHardlinks: true}
	if _, err := PreForwardCheckWithOptions(roots, intraLink, readOpts); err != nil {
		t.Fatalf("PreForwardCheckWithOptions(intra hardlink) failed: %v", err)
	}
	data, err := ManagedReadFileWithOptions(roots, intraLink, 1024, readOpts)
	if err != nil || string(data) != "INTRA_OK" {
		t.Fatalf("ManagedReadFileWithOptions(intra hardlink) = (%q, %v), want INTRA_OK", string(data), err)
	}

	if _, err := PreForwardCheckWithOptions(roots, crossLink, readOpts); err == nil {
		t.Fatal("PreForwardCheckWithOptions must reject cross-workspace hardlink via FindFirstFileNameW")
	}
	if _, err := ManagedReadFileWithOptions(roots, crossLink, 1024, readOpts); err == nil {
		t.Fatal("ManagedReadFileWithOptions must reject cross-workspace hardlink via FindFirstFileNameW")
	}

	// 写语义 (BlockSensitiveWrites: true / ManagedWriteFile) 严格拒绝硬链接。
	if _, err := PreForwardCheckWithOptions(roots, intraLink, PathCheckOptions{
		AllowIntraWorkspaceHardlinks: true,
		BlockSensitiveWrites:         true,
	}); err == nil {
		t.Fatal("PreForwardCheckWithOptions with BlockSensitiveWrites=true must reject hardlinks")
	}
	if err := ManagedWriteFile(roots, intraLink, []byte("OVERWRITE"), 0o600); err == nil {
		t.Fatal("ManagedWriteFile must always reject hardlinks")
	}
	if got, _ := os.ReadFile(intraOrig); string(got) != "INTRA_OK" {
		t.Fatalf("intraOrig modified despite rejected write: %q", string(got))
	}
}
