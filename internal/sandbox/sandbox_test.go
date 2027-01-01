package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

// TestHelperSandboxProcess is an internal test helper entrypoint invoked by subprocess tests.
func TestHelperSandboxProcess(t *testing.T) {
	mode := os.Getenv("WARDCAGE_SANDBOX_HELPER")
	if mode == "" {
		return
	}
	switch mode {
	case "echo_env":
		for _, kv := range os.Environ() {
			fmt.Println(kv)
		}
	case "sleep":
		time.Sleep(30 * time.Second)
	case "exit_code":
		os.Exit(7)
	case "cat_stdin":
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(os.Stdin)
		fmt.Print(buf.String())
	default:
		os.Exit(1)
	}
	os.Exit(0)
}

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func assertProtoErrCode(t *testing.T, err error, wantCode int) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with code %d, got nil", wantCode)
	}
	pe, ok := protocol.AsProtocolError(err)
	if !ok {
		t.Fatalf("expected *protocol.ProtocolError(%d), got %T: %v", wantCode, err, err)
	}
	if pe.Code != wantCode {
		t.Fatalf("expected protocol error code %d, got %d (%s)", wantCode, pe.Code, pe.Message)
	}
}

func TestIsTestBinary(t *testing.T) {
	if !IsTestBinary() {
		t.Fatal("expected IsTestBinary() == true inside go test")
	}
}

func TestValidateLocalPath_PercentLiteralAndTraversalMatrix(t *testing.T) {
	root := filepath.Join(t.TempDir(), "app")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	siblingRoot := root + "_secrets"
	if err := os.MkdirAll(siblingRoot, 0o755); err != nil {
		t.Fatalf("mkdir sibling: %v", err)
	}

	roots := []string{root}

	// Legitimate filenames containing literal '%' sequences MUST NOT be percent-decoded or blocked.
	validCases := []string{
		filepath.Join(root, "100%20_report.txt"),
		filepath.Join(root, "tax_15%.csv"),
		filepath.Join(root, "sub", "q1_%2e%2e_summary.md"),
	}
	for _, tc := range validCases {
		clean, matched, err := ValidateLocalPath(roots, tc)
		if err != nil {
			t.Fatalf("ValidateLocalPath(%q) unexpected error: %v", tc, err)
		}
		if clean == "" || matched == "" {
			t.Fatalf("ValidateLocalPath(%q) returned empty clean=%q matched=%q", tc, clean, matched)
		}
		if !strings.Contains(clean, "%") {
			t.Fatalf("ValidateLocalPath(%q) unexpectedly altered literal %% in %q", tc, clean)
		}
	}

	// Malicious / escaping paths MUST all fail with -32015.
	invalidCases := []string{
		"",
		"   ",
		filepath.Join(root, "..", "outside.txt"),
		filepath.Join(root, "sub", "..", "..", "etc", "passwd"),
		root + string(filepath.Separator) + `..\/..\/etc/passwd`,
		filepath.Join(siblingRoot, ".env"), // prefix collision
		`\\evil.attacker\share\payload.dll`,
		`//evil.attacker/share/payload.dll`,
		`\\.\GLOBALROOT\Device\HarddiskVolume1\Windows\win.ini`,
		`\\?\C:\workspace\app\..\..\Windows\win.ini`,
		`\??\C:\Windows\win.ini`,
		`C:..\secret.txt`,
		`C:foo.txt`,
		filepath.Join(root, "bad\x00file.txt"),
		filepath.Join(root, "bad\nfile.txt"),
		filepath.Join(root, "bad\x7ffile.txt"),
	}
	if runtime.GOOS == "windows" {
		invalidCases = append(invalidCases, filepath.Join(root, "file.txt:hiddenstream"))
	}

	for _, tc := range invalidCases {
		_, _, err := ValidateLocalPath(roots, tc)
		assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	}

	// Empty allowedRoots must fail closed with -32015.
	_, _, err := ValidateLocalPath(nil, filepath.Join(root, "ok.txt"))
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
}

func TestValidateFileURI_DecodingAndRejection(t *testing.T) {
	root := filepath.Join(t.TempDir(), "project")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	roots := []string{root}

	slashRoot := filepath.ToSlash(root)
	if runtime.GOOS == "windows" && !strings.HasPrefix(slashRoot, "/") {
		slashRoot = "/" + slashRoot
	}

	// Valid file:// URI (empty host and localhost host, including percent-encoded space & literal %).
	validURIs := []string{
		"file://" + slashRoot + "/hello%20world.txt",
		"file://localhost" + slashRoot + "/tax_15%25.csv",
	}
	for _, uri := range validURIs {
		clean, matched, err := ValidateFileURI(roots, uri)
		if err != nil {
			t.Fatalf("ValidateFileURI(%q) unexpected error: %v", uri, err)
		}
		if clean == "" || matched == "" {
			t.Fatalf("ValidateFileURI(%q) returned empty clean=%q matched=%q", uri, clean, matched)
		}
	}

	invalidURIs := []string{
		"",
		"http://example.com/file.txt",
		"file://evil.host" + slashRoot + "/file.txt",
		"file://user@localhost" + slashRoot + "/file.txt",
		"file://" + slashRoot + "/%2e%2e/%2e%2e/etc/passwd",
		"file://" + slashRoot + "/%252e%252e/etc/passwd",
		"file://" + slashRoot + "/sub%252f..%252fsecret",
		"file://" + slashRoot + "/sub%255c..%255csecret",
		"file://" + slashRoot + "/bad%00.txt",
		"file://" + slashRoot + "/bad.txt?foo=bar",
		"file://" + slashRoot + "/bad.txt#frag",
		`file://` + slashRoot + `\..\secret.txt`,
	}
	for _, uri := range invalidURIs {
		_, _, err := ValidateFileURI(roots, uri)
		assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	}
}

func TestManagedReadWriteAndPreForwardCheck_BasicAndPercentFilenames(t *testing.T) {
	root := t.TempDir()
	roots := []string{root}

	// Legitimate files with '%' in names and nested directory creation.
	targets := []string{
		filepath.Join(root, "100%20_report.txt"),
		filepath.Join(root, "nested", "dir", "tax_15%.csv"),
	}
	for i, target := range targets {
		clean, err := PreForwardCheck(roots, target)
		if err != nil {
			t.Fatalf("PreForwardCheck(new %q) failed: %v", target, err)
		}
		if clean == "" {
			t.Fatalf("PreForwardCheck(%q) returned empty clean path", target)
		}

		payload := []byte(fmt.Sprintf("payload-%d", i))
		if err := ManagedWriteFile(roots, target, payload, 0o600); err != nil {
			t.Fatalf("ManagedWriteFile(%q) failed: %v", target, err)
		}
		// Overwrite with shorter content to verify proper truncation after Phase 2 verification.
		shorter := []byte(fmt.Sprintf("ok-%d", i))
		if err := ManagedWriteFile(roots, target, shorter, 0o600); err != nil {
			t.Fatalf("ManagedWriteFile(overwrite %q) failed: %v", target, err)
		}

		got, err := ManagedReadFile(roots, target, 1024)
		if err != nil {
			t.Fatalf("ManagedReadFile(%q) failed: %v", target, err)
		}
		if !bytes.Equal(got, shorter) {
			t.Fatalf("ManagedReadFile(%q) = %q, want %q", target, got, shorter)
		}

		if _, err := PreForwardCheck(roots, target); err != nil {
			t.Fatalf("PreForwardCheck(existing %q) failed: %v", target, err)
		}
	}

	// Missing file read returns os.ErrNotExist.
	_, err := ManagedReadFile(roots, filepath.Join(root, "does_not_exist.txt"), 1024)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist for missing file, got: %v", err)
	}

	// maxBytes enforcement.
	bigTarget := filepath.Join(root, "big.bin")
	if err := ManagedWriteFile(roots, bigTarget, bytes.Repeat([]byte("A"), 200), 0o600); err != nil {
		t.Fatalf("ManagedWriteFile(big) failed: %v", err)
	}
	if _, err := ManagedReadFile(roots, bigTarget, 100); err == nil {
		t.Fatal("expected error when file exceeds maxBytes")
	}
}

func TestStartProcess_PipesKillAndV8Compat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Stdin/Stdout pipe + clean environment check.
	var stderrBuf syncBuf
	mp, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxProcess$"},
		Env:     []string{"WARDCAGE_SANDBOX_HELPER=cat_stdin", "ONLY_ALLOWED=yes"},
		Stderr:  &stderrBuf,
	})
	if err != nil {
		t.Fatalf("StartProcess(cat_stdin): %v", err)
	}
	if mp.PID() <= 0 || mp.PGID() <= 0 {
		t.Fatalf("invalid PID/PGID: %d / %d", mp.PID(), mp.PGID())
	}
	if _, err := mp.Stdin().Write([]byte("hello-layer2")); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	_ = mp.Stdin().Close()

	var out bytes.Buffer
	if _, err := out.ReadFrom(mp.Stdout()); err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	if err := mp.Wait(); err != nil {
		t.Fatalf("Wait: %v (stderr=%q)", err, stderrBuf.String())
	}
	_ = mp.Close()
	if !strings.Contains(out.String(), "hello-layer2") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	// 2. Kill terminates sleeping process quickly.
	sleepProc, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxProcess$"},
		Env:     []string{"WARDCAGE_SANDBOX_HELPER=sleep"},
	})
	if err != nil {
		t.Fatalf("StartProcess(sleep): %v", err)
	}
	killStart := time.Now()
	if err := sleepProc.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	_ = sleepProc.Wait()
	_ = sleepProc.Close()
	if elapsed := time.Since(killStart); elapsed > 2*time.Second {
		t.Fatalf("Kill + Wait took too long: %v", elapsed)
	}

	// 3. Verify explicit exit code propagation.
	var exitErrBuf syncBuf
	exitProc, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxProcess$"},
		Env:     []string{"WARDCAGE_SANDBOX_HELPER=exit_code"},
		Stderr:  &exitErrBuf,
	})
	if err != nil {
		t.Fatalf("StartProcess(exit_code): %v", err)
	}
	if err := exitProc.Wait(); err == nil {
		t.Fatal("expected non-zero exit error")
	}
	_ = exitProc.Close()
}

func TestNormalizeWorkspaceRelativePath_AndSensitiveWriteBlocklist(t *testing.T) {
	ws := t.TempDir()
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)

	roots := []string{ws}

	// Relative paths resolve against workspaceRoot or single allowedRoot.
	dotResolved, err := NormalizeWorkspaceRelativePath(roots, "", ".")
	if err != nil || filepath.Clean(dotResolved) != filepath.Clean(ws) {
		t.Fatalf("NormalizeWorkspaceRelativePath('.') = (%q, %v), want %q", dotResolved, err, ws)
	}
	subResolved, err := NormalizeWorkspaceRelativePath(roots, ws, "./src/main.go")
	if err != nil || subResolved != cleanPlatformPath(filepath.Join(ws, "src", "main.go")) {
		t.Fatalf("NormalizeWorkspaceRelativePath('./src/main.go') = (%q, %v)", subResolved, err)
	}

	// '~' outside allowedRoots is rejected with -32015.
	_, err = NormalizeWorkspaceRelativePath(roots, ws, "~/.ssh/id_rsa")
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	// '~' inside allowedRoots when homeDir is allowed resolves cleanly (except sensitive dirs).
	homeRoots := []string{homeDir}
	okHome, err := NormalizeWorkspaceRelativePath(homeRoots, homeDir, "~/notes.txt")
	if err != nil || okHome != cleanPlatformPath(filepath.Join(homeDir, "notes.txt")) {
		t.Fatalf("NormalizeWorkspaceRelativePath('~/notes.txt') = (%q, %v)", okHome, err)
	}
	_, err = PreForwardCheckWithOptions(homeRoots, filepath.Join(homeDir, ".ssh", "id_rsa"), PathCheckOptions{})
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	// Traversal '..' is always rejected with -32015.
	for _, bad := range []string{"../secret.txt", `..\secret.txt`, "src/../../etc/passwd", `\\evil\share\x`} {
		_, err := NormalizeWorkspaceRelativePath(roots, ws, bad)
		assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	}

	// Protected write targets blocked when BlockSensitiveWrites=true.
	protectedWrites := []string{
		filepath.Join(ws, ".git", "hooks", "pre-commit"),
		filepath.Join(ws, ".git", "config"),
		filepath.Join(ws, ".mcp.json"),
		filepath.Join(ws, ".cursor", "mcp.json"),
		filepath.Join(ws, ".claude", "settings.json"),
	}
	for _, target := range protectedWrites {
		_, err := PreForwardCheckWithOptions(roots, target, PathCheckOptions{BlockSensitiveWrites: true})
		assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	}

	// Normal file inside workspace passes BlockSensitiveWrites=true.
	okWrite := filepath.Join(ws, "src", "app.go")
	if _, err := PreForwardCheckWithOptions(roots, okWrite, PathCheckOptions{BlockSensitiveWrites: true}); err != nil {
		t.Fatalf("normal workspace file rejected by BlockSensitiveWrites: %v", err)
	}
}

func TestResolveWindowsCmdWrapper_AndBatchValidation(t *testing.T) {
	t.Setenv("COMSPEC", `C:\Windows\System32\cmd.exe`)

	// Non-batch executable passes through untouched.
	exe, args, isBatch, err := ResolveWindowsCmdWrapper(`C:\Program Files\nodejs\node.exe`, []string{"server.js"})
	if err != nil || isBatch || exe != `C:\Program Files\nodejs\node.exe` || len(args) != 1 {
		t.Fatalf("unexpected non-batch wrapper output: exe=%q args=%v isBatch=%v err=%v", exe, args, isBatch, err)
	}

	// .cmd / .bat wraps with COMSPEC /d /s /v:off /c and quotes metacharacters.
	exe, args, isBatch, err = ResolveWindowsCmdWrapper(`C:\Program Files\nodejs\npx.cmd`, []string{"-y", "@org/pkg", "foo&bar"})
	if err != nil || !isBatch || exe != `C:\Windows\System32\cmd.exe` {
		t.Fatalf("unexpected .cmd wrapper output: exe=%q args=%v isBatch=%v err=%v", exe, args, isBatch, err)
	}
	if len(args) != 5 || args[0] != "/d" || args[1] != "/s" || args[2] != "/v:off" || args[3] != "/c" {
		t.Fatalf("expected /d /s /v:off /c args, got %v", args)
	}
	if !strings.Contains(args[4], `"C:\Program Files\nodejs\npx.cmd"`) || !strings.Contains(args[4], `"foo&bar"`) {
		t.Fatalf("expected quoted cmd and metachar arg in %q", args[4])
	}

	// CR, LF, NUL, ", %, and ! rejected.
	for _, bad := range []string{"ok\r\ncalc", "ok\ncalc", "ok\x00calc", `ok"calc`, "%OS%", "!OS!"} {
		if _, _, _, err := ResolveWindowsCmdWrapper(`C:\tools\run.bat`, []string{bad}); err == nil {
			t.Fatalf("expected forbidden char %q in batch arg to be rejected", bad)
		}
		if _, _, _, err := ResolveWindowsCmdWrapper(`C:\tools\`+bad+`.cmd`, nil); err == nil {
			t.Fatalf("expected forbidden char %q in batch cmd to be rejected", bad)
		}
	}
}

func TestTryResolveWindowsNodeEntry(t *testing.T) {
	nodeDir := t.TempDir()
	nodeExe := filepath.Join(nodeDir, "node.exe")
	if err := os.WriteFile(nodeExe, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	npxCmd := filepath.Join(nodeDir, "npx.cmd")
	npmCmd := filepath.Join(nodeDir, "npm.cmd")
	pnpmCmd := filepath.Join(nodeDir, "pnpm.cmd")
	npxCLI := filepath.Join(nodeDir, "node_modules", "npm", "bin", "npx-cli.js")
	npmCLI := filepath.Join(nodeDir, "node_modules", "npm", "bin", "npm-cli.js")
	pnpmCLI := filepath.Join(nodeDir, "node_modules", "pnpm", "bin", "pnpm.cjs")
	for _, p := range []string{npxCLI, npmCLI, pnpmCLI} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("console.log('ok')"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		cmd     string
		wantJS  string
		inArgs  []string
		wantOK  bool
	}{
		{npxCmd, npxCLI, []string{"-y", "@pkg/mcp", `a"b%c`}, true},
		{npmCmd, npmCLI, []string{"exec", "--", "srv"}, true},
		{pnpmCmd, pnpmCLI, []string{"dlx", "srv"}, true},
		{filepath.Join(nodeDir, "other.cmd"), "", []string{"arg"}, false},
		{filepath.Join(nodeDir, "node.exe"), "", []string{"arg"}, false},
	}
	for _, tc := range cases {
		exe, outArgs, ok := TryResolveWindowsNodeEntry(tc.cmd, tc.inArgs)
		if ok != tc.wantOK {
			t.Fatalf("TryResolveWindowsNodeEntry(%q): ok=%v want=%v", tc.cmd, ok, tc.wantOK)
		}
		if !ok {
			continue
		}
		if exe != nodeExe {
			t.Fatalf("exe = %q, want %q", exe, nodeExe)
		}
		if len(outArgs) != 1+len(tc.inArgs) || outArgs[0] != tc.wantJS {
			t.Fatalf("outArgs = %v, want first=%q", outArgs, tc.wantJS)
		}
	}

	// Missing node.exe falls back to ok=false.
	_ = os.Remove(nodeExe)
	if _, _, ok := TryResolveWindowsNodeEntry(npxCmd, []string{"-y", "pkg"}); ok {
		t.Fatal("expected ok=false when sibling node.exe is absent")
	}
}

func TestManagedReadFileWithOptions_Hardlinks(t *testing.T) {
	ws := t.TempDir()
	roots := []string{ws}
	orig := filepath.Join(ws, "orig.txt")
	if err := os.WriteFile(orig, []byte("HARDLINK_READ_OK"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(ws, "link.txt")
	if err := os.Link(orig, link); err != nil {
		t.Skipf("os.Link unsupported: %v", err)
	}

	// 默认 ManagedReadFile 仍严格拒绝硬链接。
	_, err := ManagedReadFile(roots, link, 1024)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	// 开启 AllowIntraWorkspaceHardlinks 的只读路径放行工作区内硬链接。
	got, err := ManagedReadFileWithOptions(roots, link, 1024, PathCheckOptions{
		AllowIntraWorkspaceHardlinks: true,
	})
	if err != nil {
		t.Fatalf("ManagedReadFileWithOptions(AllowIntraWorkspaceHardlinks=true) failed: %v", err)
	}
	if string(got) != "HARDLINK_READ_OK" {
		t.Fatalf("got %q, want HARDLINK_READ_OK", string(got))
	}

	// 写语义 (BlockSensitiveWrites: true) 与 ManagedWriteFile 仍严格拒绝硬链接且不截断目标。
	_, err = ManagedReadFileWithOptions(roots, link, 1024, PathCheckOptions{
		AllowIntraWorkspaceHardlinks: true,
		BlockSensitiveWrites:         true,
	})
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	err = ManagedWriteFile(roots, link, []byte("TRUNCATE"), 0o600)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	after, _ := os.ReadFile(orig)
	if string(after) != "HARDLINK_READ_OK" {
		t.Fatalf("orig truncated after rejected write: %q", string(after))
	}
}

func TestBuildSeatbeltProfile_TempDirsAndIsolatedHome(t *testing.T) {
	isolated := "/Users/dev/wardcage-homes/srv1"
	stateDir := "/Users/dev/wardcage-state"
	profile, err := BuildSeatbeltProfile(Layer2Config{
		EnableSeatbelt:      true,
		RequireDirIsolation: true,
		AllowedRoots:        []string{"/workspace/app"},
		StateDir:            stateDir,
		IsolatedHome:        isolated,
	}, "/usr/local/bin/node", "/workspace/app")
	if err != nil {
		t.Fatalf("BuildSeatbeltProfile failed: %v", err)
	}
	for _, want := range []string{
		`(allow file-read* file-write* (subpath "/private/var/folders"))`,
		`(allow file-read* file-write* (subpath "/private/tmp"))`,
		`(allow file-read* file-write* (subpath "/tmp"))`,
		fmt.Sprintf(`(allow file-read* file-write* (subpath %q))`, isolated),
		fmt.Sprintf(`(deny file-exec* (subpath %q))`, isolated),
		`(deny file-exec* (subpath "/tmp"))`,
		`(deny file-exec* (subpath "/private/tmp"))`,
		fmt.Sprintf(`(deny file-read* file-write* (subpath %q))`, stateDir),
	} {
		if !strings.Contains(profile, want) {
			t.Fatalf("expected %q in profile:\n%s", want, profile)
		}
	}

	// 注入字符校验覆盖 IsolatedHome。
	if _, err := BuildSeatbeltProfile(Layer2Config{
		IsolatedHome: `/Users/dev/bad"home`,
	}, "/usr/bin/env", "/workspace/app"); err == nil {
		t.Fatal("expected S-expression injection in IsolatedHome to fail")
	}
}
