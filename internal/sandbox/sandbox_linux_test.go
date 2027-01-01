//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"golang.org/x/sys/unix"
)

func TestHelperSandboxLinuxProcess(t *testing.T) {
	mode := os.Getenv("WARDCAGE_SANDBOX_HELPER")
	if mode == "" {
		return
	}
	switch mode {
	case "v8_reserve":
		const twoGiB = 2 << 30
		mem, err := unix.Mmap(-1, 0, twoGiB, unix.PROT_NONE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
		if err != nil {
			t.Fatalf("mmap 2GiB PROT_NONE failed (RLIMIT_AS must NOT be set): %v", err)
		}
		_ = unix.Munmap(mem)
		os.Stdout.WriteString("V8_RESERVE_OK\n")
	case "check_self_layer2":
		stateDir := os.Getenv("WARDCAGE_TEST_STATE_DIR")
		allowedDir := os.Getenv("WARDCAGE_TEST_ALLOWED_DIR")
		cfg := Layer2Config{
			WriteTokenFile: true,
			AllowedRoots:   []string{allowedDir},
			StateDir:       stateDir,
		}
		if err := ApplySelfLayer2(cfg); err != nil {
			t.Fatalf("ApplySelfLayer2: %v", err)
		}
		noNewPrivs, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
		if err != nil || noNewPrivs != 1 {
			t.Fatalf("expected PR_GET_NO_NEW_PRIVS=1, got %d err=%v", noNewPrivs, err)
		}
		var nofile unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &nofile); err != nil {
			t.Fatalf("Getrlimit(NOFILE): %v", err)
		}
		if nofile.Cur > DefaultNofileLimit {
			t.Fatalf("expected RLIMIT_NOFILE <= %d, got %d", DefaultNofileLimit, nofile.Cur)
		}
		if allowedDir != "" {
			if err := os.WriteFile(filepath.Join(allowedDir, "ok.txt"), []byte("ok"), 0o600); err != nil {
				t.Fatalf("write inside allowedDir failed: %v", err)
			}
		}
		os.Stdout.WriteString("SELF_LAYER2_OK\n")
	case "shim_exec":
		// Invoke RunSelfLayer2Shim directly using FD 3 passed via ExtraFiles.
		if err := RunSelfLayer2Shim([]string{
			"--shim-fd=3",
			"--",
			"/bin/sh",
			"-c",
			"env",
		}); err != nil {
			t.Fatalf("RunSelfLayer2Shim: %v", err)
		}
	case "spawn_grandchild":
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSandboxProcess$")
		cmd.Env = []string{"WARDCAGE_SANDBOX_HELPER=sleep"}
		if err := cmd.Start(); err != nil {
			t.Fatalf("spawn grandchild: %v", err)
		}
		os.Stdout.WriteString("GRANDCHILD_PID=" + strconv.Itoa(cmd.Process.Pid) + "\n")
		_ = cmd.Wait()
	case "check_tmp_noexec":
		stateDir := os.Getenv("WARDCAGE_TEST_STATE_DIR")
		allowedDir := os.Getenv("WARDCAGE_TEST_ALLOWED_DIR")
		tmpScript := os.Getenv("WARDCAGE_TEST_TMP_SCRIPT")
		if err := ApplySelfLayer2(Layer2Config{
			WriteTokenFile:      true,
			RequireDirIsolation: true,
			AllowedRoots:        []string{allowedDir},
			StateDir:            stateDir,
		}); err != nil {
			t.Fatalf("ApplySelfLayer2: %v", err)
		}
		cmd := exec.Command(tmpScript)
		ConfigureNoWindowCmd(cmd)
		if err := cmd.Run(); err == nil {
			t.Fatalf("expected /tmp execution of %q to be blocked by Landlock", tmpScript)
		}
		os.Stdout.WriteString("TMP_EXEC_BLOCKED\n")
	case "check_symlink_root_rejected":
		symRoot := os.Getenv("WARDCAGE_TEST_SYM_ROOT")
		err := ApplySelfLayer2(Layer2Config{
			WriteTokenFile:      true,
			RequireDirIsolation: true,
			AllowedRoots:        []string{symRoot},
		})
		if err == nil {
			t.Fatal("expected symlink AllowedRoots to be rejected when RequireDirIsolation is true")
		}
		os.Stdout.WriteString("SYM_ROOT_REJECTED\n")
	case "check_landlock_net":
		stateDir := os.Getenv("WARDCAGE_TEST_STATE_DIR")
		allowedDir := os.Getenv("WARDCAGE_TEST_ALLOWED_DIR")
		blockedAddr := os.Getenv("WARDCAGE_TEST_BLOCKED_ADDR")
		allowedAddr := os.Getenv("WARDCAGE_TEST_ALLOWED_ADDR")
		portNum, _ := strconv.ParseUint(os.Getenv("WARDCAGE_TEST_ALLOWED_PORT"), 10, 16)
		if err := ApplySelfLayer2(Layer2Config{
			WriteTokenFile:      true,
			RequireDirIsolation: true,
			RestrictNetwork:     true,
			RequireNetIsolation: true,
			AllowedNetPorts:     []uint16{uint16(portNum)},
			AllowedRoots:        []string{allowedDir},
			StateDir:            stateDir,
		}); err != nil {
			t.Fatalf("ApplySelfLayer2(net): %v", err)
		}
		if conn, err := net.DialTimeout("tcp", blockedAddr, time.Second); err == nil {
			_ = conn.Close()
			t.Fatalf("expected blocked TCP connect to %s to fail under Landlock ABI v4", blockedAddr)
		}
		conn, err := net.DialTimeout("tcp", allowedAddr, time.Second)
		if err != nil {
			t.Fatalf("expected allowed TCP connect to %s (port %d) to succeed: %v", allowedAddr, portNum, err)
		}
		_ = conn.Close()
		os.Stdout.WriteString("LANDLOCK_NET_OK\n")
	case "check_net_isolation_only":
		stateDir := os.Getenv("WARDCAGE_TEST_STATE_DIR")
		allowedDir := os.Getenv("WARDCAGE_TEST_ALLOWED_DIR")
		blockedAddr := os.Getenv("WARDCAGE_TEST_BLOCKED_ADDR")
		if err := ApplySelfLayer2(Layer2Config{
			RequireNetIsolation: true,
			AllowedRoots:        []string{allowedDir},
			StateDir:            stateDir,
		}); err != nil {
			t.Fatalf("ApplySelfLayer2(RequireNetIsolation): %v", err)
		}
		if conn, err := net.DialTimeout("tcp", blockedAddr, time.Second); err == nil {
			_ = conn.Close()
			t.Fatalf("expected blocked TCP connect to %s to fail under RequireNetIsolation", blockedAddr)
		}
		os.Stdout.WriteString("NET_ISOLATION_ONLY_OK\n")
	case "check_isolated_home_and_prefix":
		stateDir := os.Getenv("WARDCAGE_TEST_STATE_DIR")
		allowedDir := os.Getenv("WARDCAGE_TEST_ALLOWED_DIR")
		isolatedHome := os.Getenv("WARDCAGE_TEST_ISOLATED_HOME")
		targetBin := os.Getenv("WARDCAGE_TEST_TARGET_BIN")
		prefixModule := os.Getenv("WARDCAGE_TEST_PREFIX_MODULE")
		homeScript := os.Getenv("WARDCAGE_TEST_HOME_SCRIPT")
		if err := applySelfLayer2WithTarget(Layer2Config{
			WriteTokenFile:      true,
			RequireDirIsolation: true,
			AllowedRoots:        []string{allowedDir},
			StateDir:            stateDir,
			IsolatedHome:        isolatedHome,
		}, targetBin, os.Stderr); err != nil {
			t.Fatalf("applySelfLayer2WithTarget: %v", err)
		}
		// 1. 隔离 HOME 可读写。
		if err := os.WriteFile(filepath.Join(isolatedHome, "cache.json"), []byte("{}"), 0o600); err != nil {
			t.Fatalf("write inside isolatedHome failed: %v", err)
		}
		// 2. 隔离 HOME 严禁执行。
		execHomeCmd := exec.Command(homeScript)
		if err := execHomeCmd.Run(); err == nil {
			t.Fatalf("expected execution inside isolatedHome %q to be blocked by Landlock", homeScript)
		}
		// 3. StateDir 控制目录仍然拒绝读取/写入。
		if _, err := os.ReadDir(stateDir); err == nil {
			t.Fatalf("expected StateDir %q to remain blocked", stateDir)
		}
		// 4. 解释器前缀 (*/bin/<exe> 父目录) 应可读取模块文件。
		if data, err := os.ReadFile(prefixModule); err != nil || string(data) != "MODULE_OK" {
			t.Fatalf("read prefix module %q failed: data=%q err=%v", prefixModule, string(data), err)
		}
		os.Stdout.WriteString("ISOLATED_HOME_AND_PREFIX_OK\n")
	}
	os.Exit(0)
}

func TestLinux_SymlinkAndParentDirEscapeBlocked(t *testing.T) {
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("TOP_SECRET"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	workspace := t.TempDir()
	roots := []string{workspace}

	// 1. Direct file symlink pointing outside workspace.
	fileLink := filepath.Join(workspace, "link.txt")
	if err := os.Symlink(secretPath, fileLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, err := PreForwardCheck(roots, fileLink)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	_, err = ManagedReadFile(roots, fileLink, 1024)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	err = ManagedWriteFile(roots, fileLink, []byte("overwrite"), 0o600)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	// Confirm outside secret was never touched.
	got, _ := os.ReadFile(secretPath)
	if string(got) != "TOP_SECRET" {
		t.Fatalf("outside secret was modified: %q", string(got))
	}

	// 2. Intermediate parent directory symlink pointing outside workspace.
	dirLink := filepath.Join(workspace, "sublink")
	if err := os.Symlink(outside, dirLink); err != nil {
		t.Fatalf("dir symlink: %v", err)
	}
	nestedTarget := filepath.Join(dirLink, "secret.txt")
	_, err = PreForwardCheck(roots, nestedTarget)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	_, err = ManagedReadFile(roots, nestedTarget, 1024)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
	err = ManagedWriteFile(roots, filepath.Join(dirLink, "new.txt"), []byte("hacked"), 0o600)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	// 3. Dangling symlink must also be rejected with -32015.
	dangling := filepath.Join(workspace, "dangling.txt")
	if err := os.Symlink(filepath.Join(outside, "nonexistent.txt"), dangling); err != nil {
		t.Fatalf("dangling symlink: %v", err)
	}
	_, err = PreForwardCheck(roots, dangling)
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
}

func TestLinux_ConcurrentSymlinkTOCTOURace(t *testing.T) {
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "shadow.txt")
	if err := os.WriteFile(secretPath, []byte("SECRET_SHADOW_DATA"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	workspace := t.TempDir()
	roots := []string{workspace}
	normalSrc := filepath.Join(workspace, "normal.txt")
	linkSrc := filepath.Join(workspace, "symlink_tmp.txt")
	target := filepath.Join(workspace, "data.txt")
	if err := os.WriteFile(normalSrc, []byte("SAFE_DATA"), 0o600); err != nil {
		t.Fatalf("write normal: %v", err)
	}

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
			_ = os.Remove(linkSrc)
			if i%2 == 0 {
				_ = os.Symlink(secretPath, linkSrc)
			} else {
				_ = os.WriteFile(linkSrc, []byte("SAFE_DATA"), 0o600)
			}
			_ = os.Rename(linkSrc, target)
		}
	}()

	const attempts = 250
	for i := 0; i < attempts; i++ {
		data, err := ManagedReadFile(roots, target, 1024)
		if err == nil {
			if bytes.Contains(data, []byte("SECRET_SHADOW_DATA")) {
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

	// Verify outside file untouched.
	got, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatalf("read secret: %v", err)
	}
	if string(got) != "SECRET_SHADOW_DATA" {
		t.Fatalf("outside secret modified during TOCTOU race: %q", string(got))
	}
}

func TestLinux_ApplySelfLayer2AndShimFD(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	allowedDir := filepath.Join(base, "workspace")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	if err := os.MkdirAll(allowedDir, 0o755); err != nil {
		t.Fatalf("mkdir allowed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. ApplySelfLayer2 inside child helper.
	var out, errBuf syncBuf
	mp, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxLinuxProcess$"},
		Env: []string{
			"WARDCAGE_SANDBOX_HELPER=check_self_layer2",
			"WARDCAGE_TEST_STATE_DIR=" + stateDir,
			"WARDCAGE_TEST_ALLOWED_DIR=" + allowedDir,
		},
		Stdout: &out,
		Stderr: &errBuf,
	})
	if err != nil {
		t.Fatalf("StartProcess: %v", err)
	}
	if err := mp.Wait(); err != nil {
		t.Fatalf("helper failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errBuf.String())
	}
	_ = mp.Close()
	if !strings.Contains(out.String(), "SELF_LAYER2_OK") {
		t.Fatalf("expected SELF_LAYER2_OK, got %q", out.String())
	}

	// 2. Test RunSelfLayer2Shim via pipe FD 3 and confirm zero shim env vars leak.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	cfgBytes, _ := json.Marshal(Layer2Config{
		WriteTokenFile: true,
		AllowedRoots:   []string{allowedDir},
		StateDir:       stateDir,
	})
	_, _ = w.Write(cfgBytes)
	_ = w.Close()

	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperSandboxLinuxProcess$")
	cmd.Env = []string{"WARDCAGE_SANDBOX_HELPER=shim_exec"}
	cmd.ExtraFiles = []*os.File{r}
	var shimOut, shimErr bytes.Buffer
	cmd.Stdout = &shimOut
	cmd.Stderr = &shimErr

	// Note: shim_exec swaps helper mode only via env; check that no WARDCAGE_SHIM* env exists.
	if err := cmd.Run(); err != nil {
		_ = r.Close()
		t.Fatalf("shim_exec failed: %v\nstdout=%s\nstderr=%s", err, shimOut.String(), shimErr.String())
	}
	_ = r.Close()
	if strings.Contains(shimOut.String(), "SHIM") {
		t.Fatalf("unexpected shim env var leaked: %q", shimOut.String())
	}
}

func TestLinux_ProcessGroupKillTree(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var out syncBuf
	mp, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxLinuxProcess$"},
		Env:     []string{"WARDCAGE_SANDBOX_HELPER=spawn_grandchild"},
		Stdout:  &out,
	})
	if err != nil {
		t.Fatalf("StartProcess: %v", err)
	}
	defer func() { _ = mp.Close() }()

	deadline := time.Now().Add(3 * time.Second)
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
		t.Fatalf("grandchild pid not observed; stdout=%q", out.String())
	}

	if err := mp.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	_ = mp.Wait()

	// Verify grandchild process group member is dead (ESRCH).
	time.Sleep(25 * time.Millisecond)
	if err := unix.Kill(grandchildPID, 0); err != unix.ESRCH {
		t.Fatalf("expected grandchild pid %d to be terminated (ESRCH), got err=%v", grandchildPID, err)
	}
}

func TestLinux_V8VirtualReserve(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var v8Out, v8Err syncBuf
	v8Proc, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxLinuxProcess$"},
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

func TestLinux_IntraWorkspaceSymlinkAllowedVsEscapeAndDangling(t *testing.T) {
	ws := t.TempDir()
	outside := t.TempDir()
	roots := []string{ws}

	realDir := filepath.Join(ws, "pnpm_store", "pkg")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "index.js"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	intraLink := filepath.Join(ws, "node_modules_pkg")
	if err := os.Symlink(realDir, intraLink); err != nil {
		t.Fatal(err)
	}

	// Strict PreForwardCheck still rejects intra-workspace symlink.
	_, err := PreForwardCheck(roots, filepath.Join(intraLink, "index.js"))
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	// AllowIntraWorkspaceSymlinks=true allows intra-workspace symlink target.
	resolved, err := PreForwardCheckWithOptions(roots, filepath.Join(intraLink, "index.js"), PathCheckOptions{
		AllowIntraWorkspaceSymlinks: true,
	})
	if err != nil {
		t.Fatalf("expected intra-workspace symlink to pass when allowed: %v", err)
	}
	if !strings.Contains(resolved, "pnpm_store") {
		t.Fatalf("expected canonical resolved path inside pnpm_store, got %q", resolved)
	}

	// Escaping symlink MUST STILL fail with -32015.
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(ws, "escape_link")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatal(err)
	}
	_, err = PreForwardCheckWithOptions(roots, filepath.Join(escapeLink, "secret.txt"), PathCheckOptions{
		AllowIntraWorkspaceSymlinks: true,
	})
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	// Dangling symlink MUST STILL fail with -32015.
	danglingLink := filepath.Join(ws, "dangling_link")
	if err := os.Symlink(filepath.Join(ws, "missing_target.txt"), danglingLink); err != nil {
		t.Fatal(err)
	}
	_, err = PreForwardCheckWithOptions(roots, danglingLink, PathCheckOptions{
		AllowIntraWorkspaceSymlinks: true,
	})
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)

	// Symlink to .git/hooks MUST STILL fail when BlockSensitiveWrites=true.
	gitHooks := filepath.Join(ws, ".git", "hooks")
	if err := os.MkdirAll(gitHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	hookLink := filepath.Join(ws, "innocent_link")
	if err := os.Symlink(gitHooks, hookLink); err != nil {
		t.Fatal(err)
	}
	_, err = PreForwardCheckWithOptions(roots, filepath.Join(hookLink, "pre-commit"), PathCheckOptions{
		AllowIntraWorkspaceSymlinks: true,
		BlockSensitiveWrites:       true,
	})
	assertProtoErrCode(t, err, protocol.ErrPathTraversalOrSymlink)
}

func TestLinux_LandlockABIv4NetAndTmpNoExec(t *testing.T) {
	abi, abiErr := probeLandlockABI()
	if abiErr != nil {
		// Verify RequireDirIsolation fails closed when kernel lacks Landlock.
		if err := applySelfLayer2WithTarget(Layer2Config{
			WriteTokenFile:      true,
			RequireDirIsolation: true,
		}, "", nil); err == nil {
			t.Fatal("expected RequireDirIsolation=true to fail closed when Landlock is unsupported")
		}
		t.Skipf("Landlock unsupported on this kernel (abiErr=%v)", abiErr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Verify /tmp lacks execute permission under Landlock.
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	allowedDir := filepath.Join(base, "workspace")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(allowedDir, 0o755); err != nil {
		t.Fatal(err)
	}

	tmpScriptFile, err := os.CreateTemp("", "wardcage-noexec-*.sh")
	if err != nil {
		t.Fatal(err)
	}
	tmpScript := tmpScriptFile.Name()
	_, _ = tmpScriptFile.WriteString("#!/bin/sh\necho SHOULD_NOT_RUN\n")
	_ = tmpScriptFile.Close()
	_ = os.Chmod(tmpScript, 0o755)
	t.Cleanup(func() { _ = os.Remove(tmpScript) })

	var tmpOut, tmpErr syncBuf
	mp, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxLinuxProcess$"},
		Env: []string{
			"WARDCAGE_SANDBOX_HELPER=check_tmp_noexec",
			"WARDCAGE_TEST_STATE_DIR=" + stateDir,
			"WARDCAGE_TEST_ALLOWED_DIR=" + allowedDir,
			"WARDCAGE_TEST_TMP_SCRIPT=" + tmpScript,
		},
		Stdout: &tmpOut,
		Stderr: &tmpErr,
	})
	if err != nil {
		t.Fatalf("StartProcess(check_tmp_noexec): %v", err)
	}
	if err := mp.Wait(); err != nil {
		t.Fatalf("check_tmp_noexec failed: %v\nstdout=%s\nstderr=%s", err, tmpOut.String(), tmpErr.String())
	}
	_ = mp.Close()
	if !strings.Contains(tmpOut.String(), "TMP_EXEC_BLOCKED") {
		t.Fatalf("expected TMP_EXEC_BLOCKED, got stdout=%q stderr=%q", tmpOut.String(), tmpErr.String())
	}

	// 2. Verify symlink AllowedRoots is rejected when RequireDirIsolation is true.
	symRoot := filepath.Join(base, "sym_root")
	if err := os.Symlink(allowedDir, symRoot); err != nil {
		t.Fatal(err)
	}
	var symOut, symErr syncBuf
	symProc, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxLinuxProcess$"},
		Env: []string{
			"WARDCAGE_SANDBOX_HELPER=check_symlink_root_rejected",
			"WARDCAGE_TEST_SYM_ROOT=" + symRoot,
		},
		Stdout: &symOut,
		Stderr: &symErr,
	})
	if err != nil {
		t.Fatalf("StartProcess(check_symlink_root_rejected): %v", err)
	}
	if err := symProc.Wait(); err != nil {
		t.Fatalf("check_symlink_root_rejected failed: %v\nstdout=%s\nstderr=%s", err, symOut.String(), symErr.String())
	}
	_ = symProc.Close()
	if !strings.Contains(symOut.String(), "SYM_ROOT_REJECTED") {
		t.Fatalf("expected SYM_ROOT_REJECTED, got stdout=%q stderr=%q", symOut.String(), symErr.String())
	}

	// 3. On Landlock ABI v4+, verify TCP network isolation + port allowlist.
	if abi < 4 {
		t.Skipf("Landlock ABI v%d < 4; skipping TCP network filter runtime check", abi)
	}
	lnAllowed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lnAllowed.Close() }()
	lnBlocked, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lnBlocked.Close() }()

	acceptLoop := func(ln net.Listener) {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}
	go acceptLoop(lnAllowed)
	go acceptLoop(lnBlocked)

	allowedPort := lnAllowed.Addr().(*net.TCPAddr).Port
	var netOut, netErr syncBuf
	netProc, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxLinuxProcess$"},
		Env: []string{
			"WARDCAGE_SANDBOX_HELPER=check_landlock_net",
			"WARDCAGE_TEST_STATE_DIR=" + stateDir,
			"WARDCAGE_TEST_ALLOWED_DIR=" + allowedDir,
			"WARDCAGE_TEST_ALLOWED_ADDR=" + lnAllowed.Addr().String(),
			"WARDCAGE_TEST_BLOCKED_ADDR=" + lnBlocked.Addr().String(),
			"WARDCAGE_TEST_ALLOWED_PORT=" + strconv.Itoa(allowedPort),
		},
		Stdout: &netOut,
		Stderr: &netErr,
	})
	if err != nil {
		t.Fatalf("StartProcess(check_landlock_net): %v", err)
	}
	if err := netProc.Wait(); err != nil {
		t.Fatalf("check_landlock_net failed: %v\nstdout=%s\nstderr=%s", err, netOut.String(), netErr.String())
	}
	_ = netProc.Close()
	if !strings.Contains(netOut.String(), "LANDLOCK_NET_OK") {
		t.Fatalf("expected LANDLOCK_NET_OK, got stdout=%q stderr=%q", netOut.String(), netErr.String())
	}
}

func TestLinux_RequireNetIsolationFailClosed(t *testing.T) {
	abi, abiErr := probeLandlockABI()
	if abiErr != nil {
		if err := applySelfLayer2WithTarget(Layer2Config{
			RequireNetIsolation: true,
		}, "", nil); err == nil {
			t.Fatal("expected RequireNetIsolation=true to fail closed when Landlock is unavailable")
		}
		return
	}
	if abi < 4 {
		if err := applySelfLayer2WithTarget(Layer2Config{
			RequireNetIsolation: true,
		}, "", nil); err == nil {
			t.Fatalf("expected RequireNetIsolation=true to fail closed on Landlock ABI v%d (< 4)", abi)
		}
		return
	}

	// Kernel supports Landlock ABI >= 4: verify RequireNetIsolation=true alone
	// enforces TCP isolation in a child helper, then skip the <4 fail-closed branch.
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	allowedDir := filepath.Join(base, "workspace")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(allowedDir, 0o755); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var out, errBuf syncBuf
	mp, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxLinuxProcess$"},
		Env: []string{
			"WARDCAGE_SANDBOX_HELPER=check_net_isolation_only",
			"WARDCAGE_TEST_STATE_DIR=" + stateDir,
			"WARDCAGE_TEST_ALLOWED_DIR=" + allowedDir,
			"WARDCAGE_TEST_BLOCKED_ADDR=" + ln.Addr().String(),
		},
		Stdout: &out,
		Stderr: &errBuf,
	})
	if err != nil {
		t.Fatalf("StartProcess(check_net_isolation_only): %v", err)
	}
	if err := mp.Wait(); err != nil {
		t.Fatalf("check_net_isolation_only failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errBuf.String())
	}
	_ = mp.Close()
	if !strings.Contains(out.String(), "NET_ISOLATION_ONLY_OK") {
		t.Fatalf("expected NET_ISOLATION_ONLY_OK, got stdout=%q stderr=%q", out.String(), errBuf.String())
	}
	t.Skipf("Landlock ABI v%d >= 4 enforces RequireNetIsolation; <4 fail-closed branch skipped after enforcement verification", abi)
}

func TestLinux_RunSelfLayer2Shim_EmptyConfigRejected(t *testing.T) {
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
		"/bin/true",
	})
	if err == nil || !strings.Contains(err.Error(), "layer2 shim config is empty") {
		t.Fatalf("expected empty shim config fail-closed error, got: %v", err)
	}
}

func TestLinux_LandlockIsolatedHomeNoExecAndInterpreterPrefix(t *testing.T) {
	if _, abiErr := probeLandlockABI(); abiErr != nil {
		t.Skipf("Landlock unsupported on this kernel (abiErr=%v)", abiErr)
	}

	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	allowedDir := filepath.Join(base, "workspace")
	isolatedHome := filepath.Join(base, "isolated-home")
	interpPrefix := filepath.Join(base, "venv")
	targetBin := filepath.Join(interpPrefix, "bin", "python3")
	prefixModule := filepath.Join(interpPrefix, "lib", "mod.py")
	homeScript := filepath.Join(isolatedHome, "run.sh")

	for _, d := range []string{stateDir, allowedDir, isolatedHome, filepath.Dir(targetBin), filepath.Dir(prefixModule)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(targetBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prefixModule, []byte("MODULE_OK"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(homeScript, []byte("#!/bin/sh\necho BAD\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var out, errBuf syncBuf
	mp, err := StartProcess(ctx, ProcessOptions{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperSandboxLinuxProcess$"},
		Env: []string{
			"WARDCAGE_SANDBOX_HELPER=check_isolated_home_and_prefix",
			"WARDCAGE_TEST_STATE_DIR=" + stateDir,
			"WARDCAGE_TEST_ALLOWED_DIR=" + allowedDir,
			"WARDCAGE_TEST_ISOLATED_HOME=" + isolatedHome,
			"WARDCAGE_TEST_TARGET_BIN=" + targetBin,
			"WARDCAGE_TEST_PREFIX_MODULE=" + prefixModule,
			"WARDCAGE_TEST_HOME_SCRIPT=" + homeScript,
		},
		Stdout: &out,
		Stderr: &errBuf,
	})
	if err != nil {
		t.Fatalf("StartProcess(check_isolated_home_and_prefix): %v", err)
	}
	if err := mp.Wait(); err != nil {
		t.Fatalf("check_isolated_home_and_prefix failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errBuf.String())
	}
	_ = mp.Close()
	if !strings.Contains(out.String(), "ISOLATED_HOME_AND_PREFIX_OK") {
		t.Fatalf("expected ISOLATED_HOME_AND_PREFIX_OK, got stdout=%q stderr=%q", out.String(), errBuf.String())
	}
}
