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

	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

// TestHelperSandboxProcess is an internal test helper entrypoint invoked by subprocess tests.
func TestHelperSandboxProcess(t *testing.T) {
	mode := os.Getenv("MCP_GUARD_SANDBOX_HELPER")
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
		Env:     []string{"MCP_GUARD_SANDBOX_HELPER=cat_stdin", "ONLY_ALLOWED=yes"},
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
		Env:     []string{"MCP_GUARD_SANDBOX_HELPER=sleep"},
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
		Env:     []string{"MCP_GUARD_SANDBOX_HELPER=exit_code"},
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
