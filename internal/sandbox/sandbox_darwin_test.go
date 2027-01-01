//go:build darwin

package sandbox

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestHelperSandboxDarwinProcess(t *testing.T) {
	mode := os.Getenv("WARDCAGE_SANDBOX_HELPER")
	if mode == "" {
		return
	}
	switch mode {
	case "check_darwin_setrlimit":
		var beforeAS, beforeNofile, beforeNproc, beforeCPU unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_AS, &beforeAS); err != nil {
			t.Fatalf("Getrlimit(RLIMIT_AS) before: %v", err)
		}
		if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &beforeNofile); err != nil {
			t.Fatalf("Getrlimit(RLIMIT_NOFILE) before: %v", err)
		}
		if err := unix.Getrlimit(unix.RLIMIT_NPROC, &beforeNproc); err != nil {
			t.Fatalf("Getrlimit(RLIMIT_NPROC) before: %v", err)
		}
		if err := unix.Getrlimit(unix.RLIMIT_CPU, &beforeCPU); err != nil {
			t.Fatalf("Getrlimit(RLIMIT_CPU) before: %v", err)
		}

		// Mode="none" must be a no-op.
		if err := ApplySelfLayer2(Layer2Config{
			Mode:        "none",
			NofileLimit: 128,
			CPULimitSec: 5,
		}); err != nil {
			t.Fatalf("ApplySelfLayer2(none): %v", err)
		}
		var afterNoneNofile unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &afterNoneNofile); err != nil {
			t.Fatalf("Getrlimit(RLIMIT_NOFILE) after none: %v", err)
		}
		if afterNoneNofile != beforeNofile {
			t.Fatalf("expected Mode=none not to modify RLIMIT_NOFILE: got=%+v want=%+v", afterNoneNofile, beforeNofile)
		}

		var warnBuf bytes.Buffer
		cfg := Layer2Config{
			WriteTokenFile: true,
			NofileLimit:    512,
			NprocLimit:     64,
			CPULimitSec:    30,
		}
		if err := applySelfLayer2OS(cfg, &warnBuf); err != nil {
			t.Fatalf("applySelfLayer2OS: %v", err)
		}

		var afterAS, afterNofile, afterNproc, afterCPU unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_AS, &afterAS); err != nil {
			t.Fatalf("Getrlimit(RLIMIT_AS) after: %v", err)
		}
		if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &afterNofile); err != nil {
			t.Fatalf("Getrlimit(RLIMIT_NOFILE) after: %v", err)
		}
		if err := unix.Getrlimit(unix.RLIMIT_NPROC, &afterNproc); err != nil {
			t.Fatalf("Getrlimit(RLIMIT_NPROC) after: %v", err)
		}
		if err := unix.Getrlimit(unix.RLIMIT_CPU, &afterCPU); err != nil {
			t.Fatalf("Getrlimit(RLIMIT_CPU) after: %v", err)
		}

		if afterAS != beforeAS {
			t.Fatalf("RLIMIT_AS must NOT be modified on Darwin: before=%+v after=%+v", beforeAS, afterAS)
		}
		wantNofile := clampDarwinLimit(512, beforeNofile.Max)
		if afterNofile.Cur != wantNofile || afterNofile.Max != beforeNofile.Max {
			t.Fatalf("unexpected RLIMIT_NOFILE: got=%+v wantCur=%d wantMax=%d", afterNofile, wantNofile, beforeNofile.Max)
		}
		wantCPU := clampDarwinLimit(30, beforeCPU.Max)
		if afterCPU.Cur != wantCPU || afterCPU.Max != beforeCPU.Max {
			t.Fatalf("unexpected RLIMIT_CPU: got=%+v wantCur=%d wantMax=%d", afterCPU, wantCPU, beforeCPU.Max)
		}
		if afterNproc.Max != beforeNproc.Max || afterNproc.Cur == 0 || (beforeNproc.Max != unix.RLIM_INFINITY && afterNproc.Cur > beforeNproc.Max) {
			t.Fatalf("unexpected RLIMIT_NPROC: got=%+v before=%+v", afterNproc, beforeNproc)
		}

		_, _ = os.Stdout.WriteString("DARWIN_SETRLIMIT_OK\n")
	}
	os.Exit(0)
}

func TestDarwin_ApplySelfLayer2_SetrlimitAndNoRLIMIT_AS(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSandboxDarwinProcess$")
	cmd.Env = append(os.Environ(), "WARDCAGE_SANDBOX_HELPER=check_darwin_setrlimit")
	ConfigureNoWindowCmd(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("darwin setrlimit helper failed: %v\noutput:\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "DARWIN_SETRLIMIT_OK") {
		t.Fatalf("expected DARWIN_SETRLIMIT_OK, got:\n%s", string(out))
	}
}

func TestDarwin_ComputeSafeNprocLimit(t *testing.T) {
	var warnBuf bytes.Buffer
	gotNonStrict := computeSafeNprocLimitDarwin(Layer2Config{
		NprocLimit:  64,
		StrictNproc: false,
	}, 4096, &warnBuf)
	if gotNonStrict < 256 || gotNonStrict > 4096 {
		t.Fatalf("expected non-strict RLIMIT_NPROC clamped within [256, 4096], got %d", gotNonStrict)
	}

	gotStrict := computeSafeNprocLimitDarwin(Layer2Config{
		NprocLimit:  64,
		StrictNproc: true,
	}, 4096, nil)
	if gotStrict != 64 {
		t.Fatalf("expected strict RLIMIT_NPROC=64, got %d", gotStrict)
	}

	gotCapped := computeSafeNprocLimitDarwin(Layer2Config{
		NprocLimit:  8192,
		StrictNproc: true,
	}, 2048, nil)
	if gotCapped != 2048 {
		t.Fatalf("expected RLIMIT_NPROC capped at rlimMax=2048, got %d", gotCapped)
	}
}

func TestDarwin_RunSelfLayer2Shim_EmptyConfigRejected(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	_ = w.Close()

	dupFD, derr := unix.Dup(int(r.Fd()))
	_ = r.Close()
	if derr != nil {
		t.Fatalf("unix.Dup: %v", derr)
	}

	err = RunSelfLayer2Shim([]string{
		fmt.Sprintf("--shim-fd=%d", dupFD),
		"--",
		"/usr/bin/true",
	})
	if err == nil || !strings.Contains(err.Error(), "layer2 shim config is empty") {
		t.Fatalf("expected empty shim config fail-closed error, got: %v", err)
	}
}

func TestDarwin_BuildSeatbeltProfile_SymlinkTargetBinary(t *testing.T) {
	tmpDir := t.TempDir()
	realBin := filepath.Join(tmpDir, "cellar", "node")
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
	if err := os.Symlink(realBin, symBin); err != nil {
		t.Fatal(err)
	}

	profile, err := BuildSeatbeltProfile(Layer2Config{
		EnableSeatbelt:      true,
		RequireDirIsolation: true,
		AllowedRoots:        []string{"/workspace/app"},
	}, symBin, "/workspace/app")
	if err != nil {
		t.Fatalf("BuildSeatbeltProfile: %v", err)
	}

	evalReal, err := filepath.EvalSymlinks(realBin)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	wantSym := fmt.Sprintf("(allow file-read* file-exec* (subpath %q))", filepath.ToSlash(symBin))
	wantReal := fmt.Sprintf("(allow file-read* file-exec* (subpath %q))", filepath.ToSlash(evalReal))
	if !strings.Contains(profile, wantSym) || !strings.Contains(profile, wantReal) {
		t.Fatalf("expected both %q and %q in profile:\n%s", wantSym, wantReal, profile)
	}
}

func TestDarwin_BuildSeatbeltProfile_TempAndIsolatedHome(t *testing.T) {
	tmpDir := t.TempDir()
	realHome := filepath.Join(tmpDir, "real-home")
	if err := os.MkdirAll(realHome, 0o700); err != nil {
		t.Fatal(err)
	}
	symHome := filepath.Join(tmpDir, "sym-home")
	if err := os.Symlink(realHome, symHome); err != nil {
		t.Fatal(err)
	}
	evalHome, err := filepath.EvalSymlinks(symHome)
	if err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(tmpDir, "wardcage-state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	evalStateDir, err := filepath.EvalSymlinks(stateDir)
	if err != nil {
		evalStateDir = stateDir
	}

	profile, err := BuildSeatbeltProfile(Layer2Config{
		EnableSeatbelt:      true,
		RequireDirIsolation: true,
		AllowedRoots:        []string{"/workspace/app"},
		StateDir:            stateDir,
		IsolatedHome:        symHome,
	}, "/usr/bin/true", "/workspace/app")
	if err != nil {
		t.Fatalf("BuildSeatbeltProfile failed: %v", err)
	}

	wantHomeAllow := fmt.Sprintf("(allow file-read* file-write* (subpath %q))", filepath.ToSlash(evalHome))
	wantHomeDenyExec := fmt.Sprintf("(deny file-exec* (subpath %q))", filepath.ToSlash(evalHome))
	wantStateDeny := fmt.Sprintf("(deny file-read* file-write* (subpath %q))", filepath.ToSlash(evalStateDir))
	if !strings.Contains(profile, wantHomeAllow) || !strings.Contains(profile, wantHomeDenyExec) || !strings.Contains(profile, wantStateDeny) {
		t.Fatalf("expected resolved isolated home allow/no-exec and state deny rules in profile:\n%s", profile)
	}
	if !strings.Contains(profile, `(allow file-read* file-write* (subpath "/private/var/folders"))`) {
		t.Fatalf("expected /private/var/folders rule in profile:\n%s", profile)
	}
}
