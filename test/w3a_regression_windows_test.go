//go:build windows

package m0_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/daemon"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/sandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/testutil"
	"golang.org/x/sys/windows"
)

func TestHelperW3AWindowsProcess(t *testing.T) {
	mode := os.Getenv("WARDCAGE_W3A_WIN_HELPER")
	if mode == "" {
		return
	}
	switch mode {
	case "check_low_il_and_v8":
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
			t.Fatal("nil IntegrityLevel SID")
		}
		ilSID := tml.Label.Sid.String()
		runtime.KeepAlive(buf)

		const twoGiB = uintptr(2) << 30
		addr, err := windows.VirtualAlloc(0, twoGiB, windows.MEM_RESERVE, windows.PAGE_NOACCESS)
		if err != nil || addr == 0 {
			t.Fatalf("VirtualAlloc(2GiB MEM_RESERVE): %v", err)
		}
		_ = windows.VirtualFree(addr, 0, windows.MEM_RELEASE)
		_, _ = os.Stdout.WriteString("IL_SID=" + ilSID + ";V8_OK=1\n")
	}
	os.Exit(0)
}

// SBX-01: Windows Layer 2 Low Integrity Level (S-1-16-4096) + JobObject Memory Limit
// + V8 2 GiB MEM_RESERVE compatibility + RequireDirIsolation fail-closed check.
func TestW3A_SBX01_WindowsLowILAndJobLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var outBuf, errBuf testutil.SyncBuffer
	mp, err := sandbox.StartProcess(ctx, sandbox.ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperW3AWindowsProcess$"},
		Env:     []string{"WARDCAGE_W3A_WIN_HELPER=check_low_il_and_v8"},
		Stdout:  &outBuf,
		Stderr:  &errBuf,
		Layer2: sandbox.Layer2Config{
			WriteTokenFile:      true,
			RequireDirIsolation: true,
			LowIntegrity:        true,
			MemoryLimitBytes:    256 * 1024 * 1024,
		},
	})
	if err != nil {
		t.Fatalf("StartProcess(check_low_il_and_v8): %v", err)
	}
	if err := mp.Wait(); err != nil {
		t.Fatalf("helper wait failed: %v (stdout=%q stderr=%q)", err, outBuf.String(), errBuf.String())
	}
	_ = mp.Close()
	if !strings.Contains(outBuf.String(), "IL_SID=S-1-16-4096;V8_OK=1") {
		t.Fatalf("expected Low IL S-1-16-4096 and V8_OK=1, got stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}

	// Verify RequireDirIsolation=true fails closed on unsafe batch wrapper / missing executable.
	ws := t.TempDir()
	batchPath := filepath.Join(ws, "tool.cmd")
	if err := os.WriteFile(batchPath, []byte("@echo off\r\necho %~1\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(ws, "pwned.txt")
	if _, err := sandbox.StartProcess(ctx, sandbox.ProcessOptions{
		Command: batchPath,
		Args:    []string{`foo"&echo PWNED>` + marker},
		Layer2: sandbox.Layer2Config{
			RequireDirIsolation: true,
		},
	}); err == nil {
		t.Fatal("expected StartProcess with injected .cmd arg to fail closed")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("injection marker should not exist: %v", err)
	}
}

// SBX-04: End-to-end Windows Named Pipe mutual auth handshake via Daemon IPC.
func TestW3A_SBX04_WindowsNamedPipeMutualAuth_E2E(t *testing.T) {
	stateDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"

	_ = testutil.StartDaemon(t, daemon.Options{
		Config:     cfg,
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cli, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial(%q): %v", stateDir, err)
	}
	defer func() { _ = cli.Close() }()

	pong, err := cli.Ping(ctx)
	if err != nil {
		t.Fatalf("cli.Ping: %v", err)
	}
	if !pong.OK || pong.DaemonPID != os.Getpid() {
		t.Fatalf("unexpected Ping response: %+v", pong)
	}
}

// SBX-01 Challenger Probe: JobMemoryLimit overflow clamping (large MemoryLimitBytes)
// does not wrap or break V8 2GiB MEM_RESERVE under Low IL + RequireDirIsolation.
func TestW3AChallenger_SBX01_JobMemoryOverflowClampAndV8Reserve(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var outBuf, errBuf testutil.SyncBuffer
	mp, err := sandbox.StartProcess(ctx, sandbox.ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperW3AWindowsProcess$"},
		Env:     []string{"WARDCAGE_W3A_WIN_HELPER=check_low_il_and_v8"},
		Stdout:  &outBuf,
		Stderr:  &errBuf,
		Layer2: sandbox.Layer2Config{
			WriteTokenFile:      true,
			RequireDirIsolation: true,
			LowIntegrity:        true,
			MemoryLimitBytes:    (^uint64(0)) / 4, // triggers *8 overflow clamping to ^uintptr(0)
		},
	})
	if err != nil {
		t.Fatalf("StartProcess(overflow MemoryLimitBytes): %v", err)
	}
	if err := mp.Wait(); err != nil {
		t.Fatalf("helper wait failed: %v (stdout=%q stderr=%q)", err, outBuf.String(), errBuf.String())
	}
	_ = mp.Close()
	if !strings.Contains(outBuf.String(), "IL_SID=S-1-16-4096;V8_OK=1") {
		t.Fatalf("expected Low IL S-1-16-4096 and V8_OK=1, got stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}
}

func TestW3A_SBX01_DefaultMediumILAndV8Reserve(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var outBuf, errBuf testutil.SyncBuffer
	mp, err := sandbox.StartProcess(ctx, sandbox.ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperW3AWindowsProcess$"},
		Env:     []string{"WARDCAGE_W3A_WIN_HELPER=check_low_il_and_v8"},
		Stdout:  &outBuf,
		Stderr:  &errBuf,
		Layer2: sandbox.Layer2Config{
			WriteTokenFile:      true,
			RequireDirIsolation: true,
		},
	})
	if err != nil {
		t.Fatalf("StartProcess(default medium IL): %v", err)
	}
	if err := mp.Wait(); err != nil {
		t.Fatalf("helper wait failed: %v (stdout=%q stderr=%q)", err, outBuf.String(), errBuf.String())
	}
	_ = mp.Close()
	if !strings.Contains(outBuf.String(), "IL_SID=S-1-16-8192;V8_OK=1") {
		t.Fatalf("expected Medium IL S-1-16-8192 and V8_OK=1 when LowIntegrity=false, got stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}
}
