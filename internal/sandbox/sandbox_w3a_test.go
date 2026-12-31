package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

func TestW3A_BuildSeatbeltProfile_RulesAndInjection(t *testing.T) {
	cfg := Layer2Config{
		EnableSeatbelt:      true,
		RestrictNetwork:     true,
		RequireDirIsolation: true,
		AllowedRoots:        []string{"/workspace/app", "/"},
		StateDir:            "/Users/dev/appstate",
		AllowedNetPorts:     []uint16{443, 8443, 443, 0},
	}

	profile, err := BuildSeatbeltProfile(cfg, "/usr/local/bin/node", "/workspace/app")
	if err != nil {
		t.Fatalf("BuildSeatbeltProfile failed: %v", err)
	}

	expectedSubstrings := []string{
		"(version 1)",
		"(deny default)",
		"(allow process-exec)",
		"(allow process-fork)",
		"(allow sysctl-read)",
		"(allow mach-lookup)",
		"(allow file-read-metadata)",
		`(allow file-read* file-write* (subpath "/workspace/app"))`,
		`(deny file-read* file-write* (subpath "/Users/dev/appstate"))`,
		`(deny file-exec* (subpath "/tmp"))`,
		`(deny file-exec* (subpath "/private/tmp"))`,
		"(deny network*)",
		`(allow network-outbound (remote ip "*:443"))`,
		`(allow network-outbound (remote ip "*:8443"))`,
	}
	for _, want := range expectedSubstrings {
		if !strings.Contains(profile, want) {
			t.Fatalf("expected profile to contain %q\nprofile:\n%s", want, profile)
		}
	}
	if strings.Contains(profile, `(subpath "/")`) {
		t.Fatalf("profile must never allow root '/':\n%s", profile)
	}

	depth := 0
	for _, r := range profile {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				t.Fatalf("unbalanced closing paren in profile:\n%s", profile)
			}
		}
	}
	if depth != 0 {
		t.Fatalf("unbalanced open parens (%d) in profile:\n%s", depth, profile)
	}

	unrestrictedProfile, err := BuildSeatbeltProfile(Layer2Config{
		EnableSeatbelt:  true,
		RestrictNetwork: false,
		AllowedRoots:    []string{"/workspace/app"},
	}, "/usr/local/bin/node", "/workspace/app")
	if err != nil {
		t.Fatalf("BuildSeatbeltProfile(unrestricted) failed: %v", err)
	}
	if !strings.Contains(unrestrictedProfile, "(allow network*)") || strings.Contains(unrestrictedProfile, "(deny network*)") {
		t.Fatalf("expected unrestricted network profile, got:\n%s", unrestrictedProfile)
	}

	// Synthetic non-existent POSIX targetBinary paths must still be preserved.
	synthProfile, err := BuildSeatbeltProfile(Layer2Config{
		EnableSeatbelt: true,
		AllowedRoots:   []string{"/workspace/app"},
	}, "/workspace/synthetic-app", "/workspace/app")
	if err != nil {
		t.Fatalf("BuildSeatbeltProfile(synthetic) failed: %v", err)
	}
	if !strings.Contains(synthProfile, `(allow file-read* file-exec* (subpath "/workspace/synthetic-app"))`) {
		t.Fatalf("expected synthetic targetBinary rule in profile:\n%s", synthProfile)
	}

	// On POSIX hosts, symlinked targetBinary must include its EvalSymlinks target in SBPL.
	if runtime.GOOS != "windows" {
		tmpDir := t.TempDir()
		realBin := filepath.Join(tmpDir, "real_cellar", "node")
		if err := os.MkdirAll(filepath.Dir(realBin), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(realBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		symBin := filepath.Join(tmpDir, "bin", "node")
		if err := os.MkdirAll(filepath.Dir(symBin), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realBin, symBin); err == nil {
			symProfile, serr := BuildSeatbeltProfile(Layer2Config{
				EnableSeatbelt:      true,
				RequireDirIsolation: true,
				AllowedRoots:        []string{"/workspace/app"},
			}, symBin, "/workspace/app")
			if serr != nil {
				t.Fatalf("BuildSeatbeltProfile(symlink) failed: %v", serr)
			}
			evalReal, rerr := filepath.EvalSymlinks(realBin)
			if rerr != nil {
				t.Fatalf("EvalSymlinks(realBin): %v", rerr)
			}
			wantRealRule := fmt.Sprintf("(allow file-read* file-exec* (subpath %q))", filepath.ToSlash(evalReal))
			if !strings.Contains(symProfile, wantRealRule) {
				t.Fatalf("expected resolved symlink rule %q in profile:\n%s", wantRealRule, symProfile)
			}
		}
	}

	// Reject S-expression injection characters across all inputs.
	badInputs := []string{
		"/workspace/bad\x00path",
		"/workspace/bad\rpath",
		"/workspace/bad\npath",
		`/workspace/bad"path`,
		`/workspace/bad\path`,
	}
	for _, bad := range badInputs {
		if _, err := BuildSeatbeltProfile(Layer2Config{AllowedRoots: []string{bad}}, "/usr/bin/env", "/workspace"); err == nil {
			t.Fatalf("expected AllowedRoots %q to be rejected", bad)
		}
		if _, err := BuildSeatbeltProfile(Layer2Config{StateDir: bad}, "/usr/bin/env", "/workspace"); err == nil {
			t.Fatalf("expected StateDir %q to be rejected", bad)
		}
		if _, err := BuildSeatbeltProfile(Layer2Config{AllowedRoots: []string{"/workspace"}}, bad, "/workspace"); err == nil {
			t.Fatalf("expected targetBinary %q to be rejected", bad)
		}
		if _, err := BuildSeatbeltProfile(Layer2Config{AllowedRoots: []string{"/workspace"}}, "/usr/bin/env", bad); err == nil {
			t.Fatalf("expected workDir %q to be rejected", bad)
		}
	}
}

func TestW3A_PathNormalizationAndEncodingBypass(t *testing.T) {
	root := filepath.Join(t.TempDir(), "app")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	roots := []string{root}

	// Legitimate percent-containing filenames remain valid.
	benign := []string{
		filepath.Join(root, "100%20_report.txt"),
		filepath.Join(root, "sub", "q1_%2e%2e_summary.md"),
		filepath.Join(root, "tax_15%.csv"),
	}
	for _, tc := range benign {
		clean, matched, err := ValidateLocalPath(roots, tc)
		if err != nil {
			t.Fatalf("ValidateLocalPath(%q) unexpected error: %v", tc, err)
		}
		if clean == "" || matched == "" {
			t.Fatalf("ValidateLocalPath(%q) empty clean/matched", tc)
		}
		if _, err := PreForwardCheckWithOptions(roots, tc, PathCheckOptions{BlockSensitiveWrites: true}); err != nil {
			t.Fatalf("PreForwardCheckWithOptions(%q) unexpected error: %v", tc, err)
		}
	}

	// Unicode Cf / Tag / Variation Selector / invisible filler characters MUST fail with -32015.
	invisibleCases := []string{
		filepath.Join(root, "\u200Bfile.txt"),
		filepath.Join(root, "\u202Etxt.exe"),
		filepath.Join(root, "\u2060file.txt"),
		filepath.Join(root, "\U000E002Efile.txt"),
		filepath.Join(root, "file\uFE00.txt"),
		filepath.Join(root, "file\U000E0100.txt"),
		filepath.Join(root, "file\u00AD.txt"),
		filepath.Join(root, "file\u034F.txt"),
	}
	for _, tc := range invisibleCases {
		_, _, err := ValidateLocalPath(roots, tc)
		assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	}

	// NFKC-collapsed traversal, UNC, and drive-relative obfuscations MUST fail with -32015.
	nfkcCases := []string{
		filepath.Join(root, "\uFF0E\uFF0E", "etc", "passwd"),
		filepath.Join(root, "\u2024\u2024", "secret.txt"),
		"\uFF3C\uFF3Cevil\uFF3Cshare\uFF3Cpayload",
		"\uFF0F\uFF0Fevil/share/payload",
		"\uFF23\uFF1Afoo.txt",
	}
	for _, tc := range nfkcCases {
		_, _, err := ValidateLocalPath(roots, tc)
		assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	}

	// Multi-layer URL-encoded traversal and NUL bytes MUST fail with -32015.
	encodedCases := []string{
		filepath.Join(root, "sub", "%2e%2e", "secret.txt"),
		filepath.Join(root, "sub", "%252e%252e", "secret.txt"),
		filepath.Join(root, "sub", "%25252e%25252e", "secret.txt"),
		filepath.Join(root, "sub", "%2e%2e%2fsecret.txt"),
		filepath.Join(root, "sub", "%2e%2e%5csecret.txt"),
		filepath.Join(root, "bad%00.txt"),
		filepath.Join(root, "bad%2500.txt"),
	}
	for _, tc := range encodedCases {
		_, _, err := ValidateLocalPath(roots, tc)
		assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	}

	// Sensitive host/write targets under URL/Unicode obfuscation MUST fail with -32015.
	sensitiveHostObfuscated := []string{
		"/home/user/.%73%73%68/id_rsa",
		"/home/user/\u200B.ssh/id_rsa",
		"/home/user/%2eaws/credentials",
		"/home/user/\uFF0Egnupg/secring.gpg",
	}
	for _, tc := range sensitiveHostObfuscated {
		assertProtoErrCode(t, CheckSensitiveHostPath(tc), protocol.ErrPathTraversalOrSymlink)
		assertProtoErrCode(t, CheckSensitiveWriteTarget(tc), protocol.ErrPathTraversalOrSymlink)
	}

	sensitiveWriteObfuscated := []string{
		"/workspace/.git/%68ooks/pre-commit",
		"/workspace/.%6dcp.json",
		"/workspace/\uFF0Egit/config",
		"/workspace/.claude/%73ettings.json",
	}
	for _, tc := range sensitiveWriteObfuscated {
		assertProtoErrCode(t, CheckSensitiveWriteTarget(tc), protocol.ErrPathTraversalOrSymlink)
	}
}

func TestW3A_HardlinkRejectedWithoutTruncation(t *testing.T) {
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	const original = "ORIGINAL_OUTSIDE_SECRET_DO_NOT_TRUNCATE"
	if err := os.WriteFile(outsideFile, []byte(original), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	ws := t.TempDir()
	hardlink := filepath.Join(ws, "hardlink.txt")
	if err := os.Link(outsideFile, hardlink); err != nil {
		t.Skipf("os.Link unsupported in temp dir: %v", err)
	}

	roots := []string{ws}

	_, err := ManagedReadFile(roots, hardlink, 1024)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	err = ManagedWriteFile(roots, hardlink, []byte("TRUNCATED"), 0o600)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	got, rerr := os.ReadFile(outsideFile)
	if rerr != nil {
		t.Fatalf("read outside file: %v", rerr)
	}
	if string(got) != original {
		t.Fatalf("outside hardlink target was modified/truncated! got=%q want=%q", string(got), original)
	}
}
