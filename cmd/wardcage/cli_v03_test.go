package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/daemon"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

func isolateV03Env(t *testing.T) (homeDir, stateDir, wsDir string) {
	t.Helper()
	homeDir = t.TempDir()
	// Use a custom state dir name so Windows ipc.PipeName appends a per-test hash suffix.
	stateDir = filepath.Join(homeDir, ".wardcage-state")
	wsDir = filepath.Join(homeDir, "workspace")
	if err := os.MkdirAll(wsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("WARDCAGE_LANG", "en")
	return homeDir, stateDir, wsDir
}

func assertNoControlTokenLeak(t *testing.T, s string) {
	t.Helper()
	if strings.Contains(strings.ToLower(s), "#token=") {
		t.Fatalf("security invariant violated: #token= leaked to stdout:\n%s", s)
	}
}

func TestV03_SetupDisableRollbackAndAgentContract(t *testing.T) {
	homeDir, stateDir, wsDir := isolateV03Env(t)

	antigravityPath := filepath.Join(homeDir, ".gemini", "antigravity", "mcp_config.json")
	cursorMCPPath := filepath.Join(homeDir, ".cursor", "mcp.json")
	claudeSettingsPath := filepath.Join(homeDir, ".claude", "settings.json")
	hermesPath := filepath.Join(homeDir, ".hermes", "mcp.json")

	for _, p := range []string{antigravityPath, cursorMCPPath, claudeSettingsPath, hermesPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	origAntigravity := `{
  "mcpServers": {
    "local_fs": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "` + filepath.ToSlash(wsDir) + `"]
    }
  }
}
`
	origCursor := `{
  // Keep this JSONC comment intact
  "mcpServers": {
    "git_repo": {
      "command": "uvx",
      "args": ["mcp-server-git", "--repository", "` + filepath.ToSlash(wsDir) + `"],
    }
  }
}
`
	origClaudeSettings := `{
  "theme": "dark",
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "echo custom-user-hook"
          }
        ]
      }
    ]
  }
}
`
	origHermes := `{
  "mcp_servers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"]
    }
  }
}
`
	for path, body := range map[string]string{
		antigravityPath:    origAntigravity,
		cursorMCPPath:      origCursor,
		claudeSettingsPath: origClaudeSettings,
		hermesPath:         origHermes,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Run `wardcage setup --non-interactive --profile guarded --json`
	var out, errBuf bytes.Buffer
	code := run([]string{
		"setup",
		"--non-interactive",
		"--profile", "guarded",
		"--mode", "auto",
		"--home", homeDir,
		"--state-dir", stateDir,
		"--workspace", wsDir,
		"--binary-path", "wardcage",
		"--skip-daemon",
		"--skip-probe",
		"--json",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("setup failed (code=%d): stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	assertNoControlTokenLeak(t, out.String())

	var setupEnv agentEnvelope
	if err := json.Unmarshal(out.Bytes(), &setupEnv); err != nil {
		t.Fatalf("unmarshal setup json: %v\n%s", err, out.String())
	}
	if setupEnv.SchemaVersion != "1" || setupEnv.Command != "setup" || !setupEnv.OK || setupEnv.ExitCode != 0 {
		t.Fatalf("unexpected setup envelope: %+v", setupEnv)
	}
	if setupEnv.Profile != "guarded" || setupEnv.TxID == "" || setupEnv.RollbackCommand == "" {
		t.Fatalf("expected profile=guarded, tx_id, rollback_command; got %+v", setupEnv)
	}
	if setupEnv.ScanSummary == nil || setupEnv.ScanSummary.ServersCount < 3 {
		t.Fatalf("expected scan_summary with >=3 servers, got %+v", setupEnv.ScanSummary)
	}

	// Verify managed.yaml was created and is discovered automatically by loadConfigOrDefault.
	managedPath := filepath.Join(stateDir, "managed.yaml")
	if _, err := os.Stat(managedPath); err != nil {
		t.Fatalf("expected managed.yaml at %s: %v", managedPath, err)
	}
	loadedCfg, loadedPath, err := loadConfigOrDefault("", stateDir)
	if err != nil {
		t.Fatalf("loadConfigOrDefault: %v", err)
	}
	if filepath.Clean(loadedPath) != filepath.Clean(managedPath) || loadedCfg.EffectiveProfile() != "guarded" {
		t.Fatalf("expected auto-discovered managed.yaml with guarded profile, got path=%q profile=%q", loadedPath, loadedCfg.EffectiveProfile())
	}

	// Verify lossless JSONC preservation + explicit --config lock in wrapped configs.
	cursorAfter, _ := os.ReadFile(cursorMCPPath)
	if !strings.Contains(string(cursorAfter), "// Keep this JSONC comment intact") {
		t.Fatalf("JSONC comment lost during setup:\n%s", string(cursorAfter))
	}
	if !strings.Contains(string(cursorAfter), mustJSONString(t, managedPath)) && !strings.Contains(string(cursorAfter), filepath.ToSlash(managedPath)) {
		t.Fatalf("expected locked --config path in wrapped cursor config:\n%s", string(cursorAfter))
	}

	// Verify lossless Claude hook merge preserved user hook and added --default-profile guarded.
	claudeAfter, _ := os.ReadFile(claudeSettingsPath)
	if !strings.Contains(string(claudeAfter), "echo custom-user-hook") || !strings.Contains(string(claudeAfter), "--default-profile guarded") {
		t.Fatalf("unexpected claude settings after setup:\n%s", string(claudeAfter))
	}

	// 2. Idempotent re-run reports changed=false and exit 0.
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"setup",
		"--non-interactive",
		"--profile", "guarded",
		"--home", homeDir,
		"--state-dir", stateDir,
		"--workspace", wsDir,
		"--binary-path", "wardcage",
		"--skip-daemon",
		"--skip-probe",
		"--json",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("idempotent setup failed: code=%d stderr=%s", code, errBuf.String())
	}
	var idemEnv struct {
		OK   bool `json:"ok"`
		Data struct {
			Changed bool `json:"changed"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &idemEnv); err != nil {
		t.Fatalf("unmarshal idempotent json: %v", err)
	}
	if !idemEnv.OK || idemEnv.Data.Changed {
		t.Fatalf("expected ok=true, changed=false on idempotent setup, got %+v", idemEnv)
	}

	// 3. `wardcage disable --non-interactive --json` unwraps configs & removes WardCage hooks while keeping user hooks and managed.yaml.
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"disable",
		"--non-interactive",
		"--home", homeDir,
		"--state-dir", stateDir,
		"--workspace", wsDir,
		"--json",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("disable failed: code=%d stderr=%s", code, errBuf.String())
	}
	assertNoControlTokenLeak(t, out.String())
	claudeDisabled, _ := os.ReadFile(claudeSettingsPath)
	if !strings.Contains(string(claudeDisabled), "echo custom-user-hook") || strings.Contains(string(claudeDisabled), "wardcage hook") {
		t.Fatalf("disable failed to preserve user hook or remove wardcage hook:\n%s", string(claudeDisabled))
	}
	if _, err := os.Stat(managedPath); err != nil {
		t.Fatalf("disable should preserve managed.yaml: %v", err)
	}

	// 4. `wardcage rollback --list --json` lists both setup and disable transactions.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"rollback", "--list", "--state-dir", stateDir, "--non-interactive", "--json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("rollback --list failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), setupEnv.TxID) {
		t.Fatalf("rollback --list missing setup tx %s:\n%s", setupEnv.TxID, out.String())
	}

	// Roll back disable tx first, then setup tx (or test conflict exit code 4 on modified file).
	var disableEnv agentEnvelope
	// Roll back latest (disable) first so setup files match setup's NewSHA256.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"rollback", "--state-dir", stateDir, "--non-interactive", "--json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("rollback latest (disable) failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	_ = disableEnv

	// Modify antigravity config externally to verify exit code 4 (conflict requiring --force).
	if err := os.WriteFile(antigravityPath, []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"rollback", "--tx", setupEnv.TxID, "--state-dir", stateDir, "--non-interactive", "--json"}, nil, &out, &errBuf)
	if code != 4 {
		t.Fatalf("expected exit 4 on external modification conflict, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	// `--force` restores original bytes verbatim!
	out.Reset()
	errBuf.Reset()
	code = run([]string{"rollback", "--tx", setupEnv.TxID, "--force", "--state-dir", stateDir, "--non-interactive", "--json"}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("rollback --force failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	restoredAntigravity, _ := os.ReadFile(antigravityPath)
	if string(restoredAntigravity) != origAntigravity {
		t.Fatalf("rollback --force did not restore exact bytes:\ngot:\n%s\nwant:\n%s", string(restoredAntigravity), origAntigravity)
	}
	restoredCursor, _ := os.ReadFile(cursorMCPPath)
	if string(restoredCursor) != origCursor {
		t.Fatalf("rollback --force did not restore cursor JSONC verbatim:\ngot:\n%s\nwant:\n%s", string(restoredCursor), origCursor)
	}

	// 5. Invalid CLI flag with --json exits 2 with valid JSON envelope.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"setup", "--profile", "bogus", "--non-interactive", "--json"}, nil, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for invalid --profile, got %d", code)
	}
	var badEnv agentEnvelope
	if err := json.Unmarshal(out.Bytes(), &badEnv); err != nil || badEnv.OK || badEnv.ExitCode != 2 {
		t.Fatalf("expected JSON exit_code=2 envelope, got err=%v env=%+v", err, badEnv)
	}
}

func TestV03_DoctorChecksFixProbeAndExitCodes(t *testing.T) {
	homeDir, stateDir, wsDir := isolateV03Env(t)

	// 1. Stale wrapped binary path -> exit 4, then --fix repairs it.
	mcpPath := filepath.Join(wsDir, ".mcp.json")
	staleBin := filepath.Join(homeDir, "missing", "wardcage")
	staleCfg := `{
  "mcpServers": {
    "echo_srv": {
      "command": ` + mustJSONString(t, staleBin) + `,
      "args": ["wrap", "--server-id", "echo_srv", "--", "npx", "-y", "echo"]
    }
  }
}
`
	if err := os.WriteFile(mcpPath, []byte(staleCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"doctor", "--home", homeDir, "--state-dir", stateDir, "--workspace", wsDir, "--non-interactive", "--json"}, nil, &out, &errBuf)
	if code != 4 {
		t.Fatalf("expected exit 4 for stale wrapper binary path, got %d\nout=%s\nerr=%s", code, out.String(), errBuf.String())
	}
	assertNoControlTokenLeak(t, out.String())

	var docEnv struct {
		OK       bool                `json:"ok"`
		ExitCode int                 `json:"exit_code"`
		Checks   []doctorCheckResult `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &docEnv); err != nil {
		t.Fatalf("unmarshal doctor json: %v\n%s", err, out.String())
	}
	if len(docEnv.Checks) != 8 {
		t.Fatalf("expected 8 doctor checks, got %d", len(docEnv.Checks))
	}
	foundEnvCheck := false
	for _, c := range docEnv.Checks {
		if c.Name == "env_reachability" {
			foundEnvCheck = true
		}
	}
	if !foundEnvCheck {
		t.Fatalf("expected env_reachability check in doctor output: %+v", docEnv.Checks)
	}

	// `--fix` repairs the stale path (daemon still stopped -> exit 3 warning, binary_path Fixed=true).
	out.Reset()
	errBuf.Reset()
	code = run([]string{"doctor", "--fix", "--home", homeDir, "--state-dir", stateDir, "--workspace", wsDir, "--non-interactive", "--json"}, nil, &out, &errBuf)
	if code != 3 && code != 0 {
		t.Fatalf("expected exit 0 or 3 after --fix, got %d\nout=%s\nerr=%s", code, out.String(), errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &docEnv); err != nil {
		t.Fatalf("unmarshal doctor --fix json: %v", err)
	}
	foundFixed := false
	for _, c := range docEnv.Checks {
		if c.Name == "binary_path" && c.Fixed && c.Status == "pass" {
			foundFixed = true
		}
	}
	if !foundFixed {
		t.Fatalf("expected binary_path to be fixed=true & status=pass, got %+v", docEnv.Checks)
	}

	// 2. `--probe` against mock-stdio server via test binary helper.
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(envCLITestHelper, "mock-stdio")
	probeMCP := `{
  "mcpServers": {
    "mock_echo": {
      "command": ` + mustJSONString(t, selfExe) + `,
      "args": []
    }
  }
}
`
	if err := os.WriteFile(mcpPath, []byte(probeMCP), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	_ = run([]string{"doctor", "--probe", "--home", homeDir, "--state-dir", stateDir, "--workspace", wsDir, "--non-interactive", "--json"}, nil, &out, &errBuf)
	if err := json.Unmarshal(out.Bytes(), &docEnv); err != nil {
		t.Fatalf("unmarshal doctor --probe json: %v\n%s", err, out.String())
	}
	probePassed := false
	for _, c := range docEnv.Checks {
		if c.Name == "live_probe" && c.Status == "pass" {
			probePassed = true
		}
	}
	if !probePassed {
		t.Fatalf("expected live_probe status=pass, got %+v", docEnv.Checks)
	}
	t.Setenv(envCLITestHelper, "")

	// 3. Corrupted audit ledger causes exit code 1.
	dbPath := filepath.Join(stateDir, "ledger.db")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, []byte("not-a-valid-sqlite-database"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"doctor", "--home", homeDir, "--state-dir", stateDir, "--workspace", wsDir, "--non-interactive", "--json"}, nil, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 on corrupt audit ledger, got %d\nout=%s", code, out.String())
	}
}

func TestV03_DaemonLifecycleStopResumeAndUIEnsure(t *testing.T) {
	// Build binary BEFORE overriding HOME so Go reuses host module cache.
	binName := "wardcage-v03-test"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	configureNoWindowCLICmd(buildCmd)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/wardcage failed: %v\n%s", err, string(out))
	}

	_, stateDir, _ := isolateV03Env(t)

	// 1. Real compiled binary `wardcage ui --state-dir <stateDir>` auto-launches daemon via EnsureDaemon.
	uiCmd := exec.Command(binPath, "ui", "--state-dir", stateDir)
	configureNoWindowCLICmd(uiCmd)
	var uiOut, uiErr bytes.Buffer
	uiCmd.Stdout = &uiOut
	uiCmd.Stderr = &uiErr
	if err := uiCmd.Run(); err != nil {
		t.Fatalf("compiled binary ui failed: %v\nstdout=%s\nstderr=%s", err, uiOut.String(), uiErr.String())
	}
	if !strings.Contains(uiOut.String(), "http://127.0.0.1:") || !strings.Contains(uiOut.String(), "#token=") {
		t.Fatalf("expected launch URL with #token=, got %q", uiOut.String())
	}

	// Ensure daemon_stop cleans up and binary handle is released before TempDir cleanup on Windows.
	t.Cleanup(func() {
		stopCmd := exec.Command(binPath, "daemon", "stop", "--state-dir", stateDir)
		configureNoWindowCLICmd(stopCmd)
		_ = stopCmd.Run()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if rerr := os.Remove(binPath); rerr == nil || errors.Is(rerr, os.ErrNotExist) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	})

	// 2. Verify runtime.json exists and contains NO token.
	rtRaw, err := os.ReadFile(ipc.RuntimeInfoPath(stateDir))
	if err != nil {
		t.Fatalf("read runtime.json: %v", err)
	}
	if strings.Contains(strings.ToLower(string(rtRaw)), "token") {
		t.Fatalf("runtime.json leaked token:\n%s", string(rtRaw))
	}

	// 3. Test `ui --open` via in-process run() against the running daemon with openBrowserFn hooked.
	var openedURL string
	origOpen := openBrowserFn
	openBrowserFn = func(u string) error {
		openedURL = u
		return nil
	}
	t.Cleanup(func() { openBrowserFn = origOpen })

	var inUIOut, inUIErr bytes.Buffer
	if code := run([]string{"ui", "--state-dir", stateDir, "--open"}, nil, &inUIOut, &inUIErr); code != 0 {
		t.Fatalf("in-process ui --open failed: code=%d stderr=%s", code, inUIErr.String())
	}
	if !strings.Contains(openedURL, "#token=") {
		t.Fatalf("openBrowserFn did not receive launch URL, got %q", openedURL)
	}

	// 4. Trigger kill switch, verify doctor reports exit 4, then `daemon resume` clears it.
	var killOut, killErr bytes.Buffer
	if code := run([]string{"kill", "--state-dir", stateDir}, nil, &killOut, &killErr); code != 0 {
		t.Fatalf("kill failed: code=%d stderr=%s", code, killErr.String())
	}

	var docOut, docErr bytes.Buffer
	if code := run([]string{"doctor", "--state-dir", stateDir, "--non-interactive", "--json"}, nil, &docOut, &docErr); code != 4 {
		t.Fatalf("expected exit 4 when daemon is killed, got %d\nout=%s", code, docOut.String())
	}

	var resOut, resErr bytes.Buffer
	if code := run([]string{"daemon", "resume", "--state-dir", stateDir, "--non-interactive", "--json"}, nil, &resOut, &resErr); code != 0 {
		t.Fatalf("daemon resume failed: code=%d out=%s err=%s", code, resOut.String(), resErr.String())
	}
	assertNoControlTokenLeak(t, resOut.String())

	// Confirm daemon Ping reports Killed=false after resume.
	dialCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	client, derr := ipc.Dial(dialCtx, stateDir)
	cancel()
	if derr != nil {
		t.Fatalf("ipc.Dial after resume failed: %v", derr)
	}
	pingResp, perr := client.Ping(context.Background())
	_ = client.Close()
	if perr != nil || pingResp == nil || pingResp.Killed {
		t.Fatalf("expected Killed=false after resume, got resp=%+v err=%v", pingResp, perr)
	}

	// 5. `daemon stop` gracefully shuts down daemon and removes runtime.json.
	var stopOut, stopErr bytes.Buffer
	if code := run([]string{"daemon", "stop", "--state-dir", stateDir, "--non-interactive", "--json"}, nil, &stopOut, &stopErr); code != 0 {
		t.Fatalf("daemon stop failed: code=%d out=%s err=%s", code, stopOut.String(), stopErr.String())
	}
	assertNoControlTokenLeak(t, stopOut.String())
	if _, err := os.Stat(ipc.RuntimeInfoPath(stateDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected runtime.json to be removed after daemon stop, got err=%v", err)
	}
}

func TestV03_PolicySuggestAndConverge(t *testing.T) {
	_, stateDir, wsDir := isolateV03Env(t)

	// Seed managed.yaml in guarded posture.
	cfgPath := filepath.Join(stateDir, "managed.yaml")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	guardedYAML := `version: 1
security:
  profile: guarded
  namespace_prefix: auto
  allowed_workspace_roots:
    - "` + filepath.ToSlash(wsDir) + `"
servers:
  fs:
    transport: stdio
    trust_on_first_use: true
  github:
    transport: stdio
    trust_on_first_use: true
    untrusted_source: true
`
	if err := os.WriteFile(cfgPath, []byte(guardedYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed SQLite observations directly.
	dbPath := filepath.Join(stateDir, "ledger.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := st.RecordObservation(ctx, store.ObservationInput{
		ServerID:     "fs",
		ToolName:     "read_file",
		ArgShape:     "path",
		ServerKind:   store.ServerKindLocalResource,
		LastDecision: "ALLOW",
		InferredRisk: "low",
		InferredTags: []string{"read_fs"},
		ArgKeys:      []string{"path"},
		PathRoots:    []string{filepath.ToSlash(wsDir)},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordObservation(ctx, store.ObservationInput{
		ServerID:     "github",
		ToolName:     "get_issue",
		ArgShape:     "owner,repo",
		ServerKind:   store.ServerKindRemoteAPI,
		LastDecision: "ALLOW",
		InferredRisk: "low",
		InferredTags: []string{"read_external"},
		ArgKeys:      []string{"owner", "repo"},
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// 1. `policy suggest --non-interactive --json`
	var sugOut, sugErr bytes.Buffer
	if code := run([]string{"policy", "suggest", "--state-dir", stateDir, "--non-interactive", "--json"}, nil, &sugOut, &sugErr); code != 0 {
		t.Fatalf("policy suggest failed: code=%d out=%s err=%s", code, sugOut.String(), sugErr.String())
	}
	assertNoControlTokenLeak(t, sugOut.String())
	if !strings.Contains(sugOut.String(), "read_file") || !strings.Contains(sugOut.String(), "get_issue") {
		t.Fatalf("expected suggested tools in output:\n%s", sugOut.String())
	}

	// 2. `policy converge` preview (without --apply) leaves file untouched.
	var prevOut, prevErr bytes.Buffer
	if code := run([]string{"policy", "converge", "--config", cfgPath, "--state-dir", stateDir, "--non-interactive", "--json"}, nil, &prevOut, &prevErr); code != 0 {
		t.Fatalf("policy converge preview failed: code=%d out=%s err=%s", code, prevOut.String(), prevErr.String())
	}
	afterPreview, _ := os.ReadFile(cfgPath)
	if string(afterPreview) != guardedYAML {
		t.Fatalf("policy converge without --apply mutated config")
	}

	// 3. `policy converge --apply` atomically updates config to strict + explicit allow_tools.
	var appOut, appErr bytes.Buffer
	if code := run([]string{"policy", "converge", "--config", cfgPath, "--state-dir", stateDir, "--apply", "--non-interactive", "--json"}, nil, &appOut, &appErr); code != 0 {
		t.Fatalf("policy converge --apply failed: code=%d out=%s err=%s", code, appOut.String(), appErr.String())
	}
	assertNoControlTokenLeak(t, appOut.String())

	var convEnv struct {
		OK   bool   `json:"ok"`
		TxID string `json:"tx_id"`
		Data struct {
			Applied bool `json:"applied"`
			Changed bool `json:"changed"`
		} `json:"data"`
	}
	if err := json.Unmarshal(appOut.Bytes(), &convEnv); err != nil {
		t.Fatalf("unmarshal converge json: %v", err)
	}
	if !convEnv.OK || !convEnv.Data.Applied || !convEnv.Data.Changed || convEnv.TxID == "" {
		t.Fatalf("unexpected converge result: %+v", convEnv)
	}

	convergedCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load converged config: %v", err)
	}
	if convergedCfg.EffectiveProfile() != "strict" {
		t.Fatalf("expected converged profile=strict, got %q", convergedCfg.EffectiveProfile())
	}
	if len(convergedCfg.Servers["fs"].AllowTools) != 1 || len(convergedCfg.Servers["fs"].AllowTools[0].PathPrefixes) == 0 {
		t.Fatalf("expected fs allow_tools with path_prefixes, got %+v", convergedCfg.Servers["fs"].AllowTools)
	}
	if len(convergedCfg.Servers["github"].AllowTools) != 1 || len(convergedCfg.Servers["github"].AllowTools[0].PathPrefixes) != 0 {
		t.Fatalf("remote_api github must NOT have path_prefixes, got %+v", convergedCfg.Servers["github"].AllowTools)
	}
}

func TestV03_ScanSummaryWrapConfig9ClientsAndHookDefaultProfile(t *testing.T) {
	homeDir, stateDir, wsDir := isolateV03Env(t)

	agPath := filepath.Join(homeDir, ".gemini", "antigravity", "mcp_config.json")
	if err := os.MkdirAll(filepath.Dir(agPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agPath, []byte(`{
  "mcpServers": {
    "fs_bare": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "`+filepath.ToSlash(wsDir)+`"]
    }
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. `scan --summary` outputs <=5 concise lines.
	var sumOut, sumErr bytes.Buffer
	if code := run([]string{"scan", "--summary", "--home", homeDir, "--workspace", wsDir}, nil, &sumOut, &sumErr); code != 0 {
		t.Fatalf("scan --summary failed: code=%d stderr=%s", code, sumErr.String())
	}
	lines := strings.Split(strings.TrimSpace(sumOut.String()), "\n")
	if len(lines) > 5 || !strings.Contains(sumOut.String(), "wardcage setup") {
		t.Fatalf("unexpected scan --summary (%d lines):\n%s", len(lines), sumOut.String())
	}

	// 2. `scan --non-interactive --json` emits machine contract.
	var scanJSONOut, scanJSONErr bytes.Buffer
	if code := run([]string{"scan", "--non-interactive", "--json", "--home", homeDir, "--workspace", wsDir}, nil, &scanJSONOut, &scanJSONErr); code != 0 {
		t.Fatalf("scan --json failed: code=%d stderr=%s", code, scanJSONErr.String())
	}
	assertNoControlTokenLeak(t, scanJSONOut.String())
	var scanEnv agentEnvelope
	if err := json.Unmarshal(scanJSONOut.Bytes(), &scanEnv); err != nil || scanEnv.ScanSummary == nil || scanEnv.ScanSummary.FilesScanned < 1 {
		t.Fatalf("unexpected scan JSON envelope: err=%v env=%+v", err, scanEnv)
	}

	// 3. `wrap-config --client antigravity --non-interactive --json` locks --config absPath.
	cfgPath := filepath.Join(stateDir, "managed.yaml")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("version: 1\nsecurity:\n  profile: guarded\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var wcOut, wcErr bytes.Buffer
	if code := run([]string{
		"wrap-config",
		"--client", "antigravity",
		"--home", homeDir,
		"--config", cfgPath,
		"--binary-path", "wardcage",
		"--non-interactive",
		"--json",
	}, nil, &wcOut, &wcErr); code != 0 {
		t.Fatalf("wrap-config antigravity failed: code=%d out=%s err=%s", code, wcOut.String(), wcErr.String())
	}
	assertNoControlTokenLeak(t, wcOut.String())
	agWrapped, _ := os.ReadFile(agPath)
	var agDoc struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(agWrapped, &agDoc); err != nil {
		t.Fatalf("unmarshal wrapped antigravity config: %v\n%s", err, string(agWrapped))
	}
	fsArgs := agDoc.MCPServers["fs_bare"].Args
	lockedFound := false
	for i := 0; i+1 < len(fsArgs); i++ {
		if fsArgs[i] == "--config" && filepath.Clean(fsArgs[i+1]) == filepath.Clean(cfgPath) {
			lockedFound = true
			break
		}
	}
	if !lockedFound {
		t.Fatalf("wrap-config did not lock --config path %q in args %v", cfgPath, fsArgs)
	}

	// 4. `hook --default-profile guarded` with NO config file on disk.
	// Remove managed.yaml so no config file exists anywhere.
	_ = os.Remove(cfgPath)

	// 4a. Low-risk undeclared tool under --default-profile guarded -> allow.
	var hkAllowOut, hkAllowErr bytes.Buffer
	if code := run([]string{"hook", "claude-code", "--event", "PreToolUse", "--default-profile", "guarded"},
		strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"mcp__fs__read_file","tool_input":{"path":"readme.md"}}`),
		&hkAllowOut, &hkAllowErr); code != 0 {
		t.Fatalf("hook guarded allow failed: code=%d stderr=%s", code, hkAllowErr.String())
	}
	if !strings.Contains(hkAllowOut.String(), `"permissionDecision":"allow"`) {
		t.Fatalf("expected allow under --default-profile guarded, got %s", hkAllowOut.String())
	}

	// 4b. High-risk/destructive undeclared tool under --default-profile guarded -> ask.
	var hkAskOut, hkAskErr bytes.Buffer
	if code := run([]string{"hook", "claude-code", "--event", "PreToolUse", "--default-profile", "guarded"},
		strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"mcp__fs__delete_file","tool_input":{"path":"readme.md"}}`),
		&hkAskOut, &hkAskErr); code != 0 {
		t.Fatalf("hook guarded ask failed: code=%d stderr=%s", code, hkAskErr.String())
	}
	if !strings.Contains(hkAskOut.String(), `"permissionDecision":"ask"`) {
		t.Fatalf("expected ask for delete_file under --default-profile guarded, got %s", hkAskOut.String())
	}

	// 4c. Same low-risk undeclared tool WITHOUT --default-profile (strict default) -> deny.
	var hkDenyOut, hkDenyErr bytes.Buffer
	if code := run([]string{"hook", "claude-code", "--event", "PreToolUse"},
		strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"mcp__fs__read_file","tool_input":{"path":"readme.md"}}`),
		&hkDenyOut, &hkDenyErr); code != 0 {
		t.Fatalf("hook strict deny failed: code=%d stderr=%s", code, hkDenyErr.String())
	}
	if !strings.Contains(hkDenyOut.String(), `"permissionDecision":"deny"`) {
		t.Fatalf("expected deny under default strict posture, got %s", hkDenyOut.String())
	}

	// 4d. Untrusted external server in PostToolUse under --default-profile guarded -> [MCP_UNTRUSTED_DATA ...].
	var hkPostOut, hkPostErr bytes.Buffer
	if code := run([]string{"hook", "cursor", "--event", "afterMCPExecution", "--default-profile", "guarded"},
		strings.NewReader(`{"hook_event_name":"afterMCPExecution","server_name":"github","tool_name":"get_issue","result_json":{"content":[{"type":"text","text":"issue body"}]}}`),
		&hkPostOut, &hkPostErr); code != 0 {
		t.Fatalf("hook guarded PostToolUse failed: code=%d stderr=%s", code, hkPostErr.String())
	}
	if !strings.Contains(hkPostOut.String(), "[MCP_UNTRUSTED_DATA") {
		t.Fatalf("expected [MCP_UNTRUSTED_DATA fence for github under --default-profile guarded, got %s", hkPostOut.String())
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestV03_InitProfileFlag(t *testing.T) {
	_, _, wsDir := isolateV03Env(t)

	// 1. `--profile guarded --stdout`
	var out, errBuf bytes.Buffer
	code := run([]string{"init", "--profile", "guarded", "--workspace", wsDir, "--stdout"}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init --profile guarded --stdout failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `profile: "guarded"`) || !strings.Contains(out.String(), `default_action: "allow"`) || !strings.Contains(out.String(), "trust_on_first_use: true") {
		t.Fatalf("expected guarded profile YAML, got:\n%s", out.String())
	}

	// 2. `--profile observe --output <path>` loads cleanly with EffectiveProfile() == "observe"
	obsPath := filepath.Join(wsDir, "observe.yaml")
	out.Reset()
	errBuf.Reset()
	code = run([]string{"init", "--profile", "observe", "--workspace", wsDir, "--output", obsPath}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init --profile observe failed: code=%d stderr=%s", code, errBuf.String())
	}
	obsCfg, err := config.Load(obsPath)
	if err != nil {
		t.Fatalf("config.Load(observe.yaml): %v", err)
	}
	if obsCfg.EffectiveProfile() != "observe" {
		t.Fatalf("expected profile=observe, got %q", obsCfg.EffectiveProfile())
	}

	// 3. `--profile strict --output <path>` loads cleanly with EffectiveProfile() == "strict" and default_action == "deny"
	strictPath := filepath.Join(wsDir, "strict.yaml")
	out.Reset()
	errBuf.Reset()
	code = run([]string{"init", "--profile", "strict", "--workspace", wsDir, "--output", strictPath}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init --profile strict failed: code=%d stderr=%s", code, errBuf.String())
	}
	strictCfg, err := config.Load(strictPath)
	if err != nil {
		t.Fatalf("config.Load(strict.yaml): %v", err)
	}
	if strictCfg.EffectiveProfile() != "strict" || strictCfg.Security.DefaultAction != config.DefaultActionDeny {
		t.Fatalf("expected strict profile with default_action=deny, got profile=%q default_action=%q", strictCfg.EffectiveProfile(), strictCfg.Security.DefaultAction)
	}

	// 4. Invalid `--profile` exits 2
	out.Reset()
	errBuf.Reset()
	code = run([]string{"init", "--profile", "invalid", "--stdout"}, nil, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for invalid --profile, got %d (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
	}
}

func TestV03_DoctorBrokenLocalConfigNotMaskedByManagedYAML(t *testing.T) {
	homeDir, stateDir, wsDir := isolateV03Env(t)

	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	managedPath := filepath.Join(stateDir, "managed.yaml")
	if err := os.WriteFile(managedPath, []byte("version: 1\nsecurity:\n  profile: guarded\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Plant malformed ./wardcage.yaml in working directory.
	localCfgPath := filepath.Join(wsDir, "wardcage.yaml")
	if err := os.WriteFile(localCfgPath, []byte("version: 1\nsecurity:\n  profile: [unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(wsDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})

	var out, errBuf bytes.Buffer
	code := run([]string{"doctor", "--home", homeDir, "--state-dir", stateDir, "--workspace", wsDir, "--non-interactive", "--json"}, nil, &out, &errBuf)
	if code != 4 {
		t.Fatalf("expected exit 4 for broken ./wardcage.yaml, got %d\nout=%s\nerr=%s", code, out.String(), errBuf.String())
	}

	var docEnv struct {
		OK       bool                `json:"ok"`
		ExitCode int                 `json:"exit_code"`
		Checks   []doctorCheckResult `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &docEnv); err != nil {
		t.Fatalf("unmarshal doctor json: %v\n%s", err, out.String())
	}
	var policyCheck *doctorCheckResult
	for i := range docEnv.Checks {
		if docEnv.Checks[i].Name == "policy_config" {
			policyCheck = &docEnv.Checks[i]
			break
		}
	}
	if policyCheck == nil || policyCheck.Status != "fail" || !strings.Contains(policyCheck.Message, "wardcage.yaml") {
		t.Fatalf("expected policy_config fail mentioning wardcage.yaml (not masked by managed.yaml), got %+v", policyCheck)
	}
}

func TestM3A_SetupWrapRemoteForceResetAndProbeTimeout(t *testing.T) {
	homeDir, stateDir, wsDir := isolateV03Env(t)

	claudeMCPPath := filepath.Join(homeDir, ".mcp.json")
	if err := os.WriteFile(filepath.Join(wsDir, ".mcp.json"), []byte(`{
  "mcpServers": {
    "remote_api": {
      "url": "https://api.example.com/mcp",
      "headers": {
        "Authorization": "Bearer example-token-placeholder"
      }
    },
    "local_fs": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "`+filepath.ToSlash(wsDir)+`"]
    }
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = claudeMCPPath

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(wsDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// 1. Default setup leaves remote URL unchanged and reports unwrapped_remote_servers + hint.
	var out, errBuf bytes.Buffer
	code := run([]string{
		"setup",
		"--non-interactive",
		"--profile", "guarded",
		"--home", homeDir,
		"--state-dir", stateDir,
		"--workspace", wsDir,
		"--binary-path", "wardcage",
		"--skip-daemon",
		"--skip-probe",
		"--json",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("setup default failed (code=%d): out=%s err=%s", code, out.String(), errBuf.String())
	}
	var env struct {
		OK        bool     `json:"ok"`
		NextSteps []string `json:"next_steps"`
		Data      struct {
			UnwrappedRemoteServers []string `json:"unwrapped_remote_servers"`
			WrapRemote             bool     `json:"wrap_remote"`
			ForceReset             bool     `json:"force_reset"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal setup json: %v\n%s", err, out.String())
	}
	if !env.OK || env.Data.WrapRemote || len(env.Data.UnwrappedRemoteServers) != 1 || env.Data.UnwrappedRemoteServers[0] != "remote_api" {
		t.Fatalf("expected unwrapped_remote_servers=[remote_api], got %+v", env)
	}
	hasHint := false
	for _, s := range env.NextSteps {
		if strings.Contains(s, "--wrap-remote") {
			hasHint = true
		}
	}
	if !hasHint {
		t.Fatalf("expected --wrap-remote in next_steps, got %v", env.NextSteps)
	}

	wsCfgAfterDefault, _ := os.ReadFile(filepath.Join(wsDir, ".mcp.json"))
	if !strings.Contains(string(wsCfgAfterDefault), "https://api.example.com/mcp") {
		t.Fatalf("default setup should NOT rewrite remote URL:\n%s", string(wsCfgAfterDefault))
	}

	// 2. Customize managed.yaml via `policy allow --apply` and re-run setup without --force-reset -> incremental merge preserves custom rule.
	managedPath := filepath.Join(stateDir, "managed.yaml")
	var allowOut, allowErr bytes.Buffer
	if c := runPolicyCommand(context.Background(), []string{
		"allow", "--config", managedPath, "--state-dir", stateDir,
		"--server", "local_fs", "--tool", "custom_manual_tool", "--risk", "low", "--apply",
	}, &allowOut, &allowErr); c != 0 {
		t.Fatalf("policy allow on managed.yaml failed (%d): out=%s err=%s", c, allowOut.String(), allowErr.String())
	}

	// 3. Re-run with --wrap-remote -> rewrites remote URL to 127.0.0.1:8787/mcp/remote_api and preserves custom rule!
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"setup",
		"--wrap-remote",
		"--non-interactive",
		"--profile", "guarded",
		"--home", homeDir,
		"--state-dir", stateDir,
		"--workspace", wsDir,
		"--binary-path", "wardcage",
		"--skip-daemon",
		"--skip-probe",
		"--probe-timeout", "2s",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("setup --wrap-remote failed (code=%d): out=%s err=%s", code, out.String(), errBuf.String())
	}
	wsCfgWrapped, _ := os.ReadFile(filepath.Join(wsDir, ".mcp.json"))
	if !strings.Contains(string(wsCfgWrapped), "http://127.0.0.1:8787/mcp/remote_api") {
		t.Fatalf("expected --wrap-remote to rewrite remote URL, got:\n%s", string(wsCfgWrapped))
	}
	managedAfterMerge, _ := os.ReadFile(managedPath)
	if !strings.Contains(string(managedAfterMerge), "custom_manual_tool") {
		t.Fatalf("incremental merge lost manual allow_tools entry:\n%s", string(managedAfterMerge))
	}

	// 4. --force-reset overwrites managed.yaml from scratch (removes custom_manual_tool).
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"setup",
		"--force-reset",
		"--non-interactive",
		"--profile", "guarded",
		"--home", homeDir,
		"--state-dir", stateDir,
		"--workspace", wsDir,
		"--binary-path", "wardcage",
		"--skip-daemon",
		"--skip-probe",
		"--json",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("setup --force-reset failed (code=%d): out=%s err=%s", code, out.String(), errBuf.String())
	}
	managedAfterReset, _ := os.ReadFile(managedPath)
	if strings.Contains(string(managedAfterReset), "custom_manual_tool") {
		t.Fatalf("--force-reset should overwrite managed.yaml from scratch:\n%s", string(managedAfterReset))
	}

	// 5. Invalid --probe-timeout exits 2.
	out.Reset()
	errBuf.Reset()
	if c := run([]string{"setup", "--probe-timeout", "-1s", "--json"}, nil, &out, &errBuf); c != 2 {
		t.Fatalf("expected exit 2 for negative --probe-timeout, got %d", c)
	}
}

func TestM3A_DoctorEnvReachabilityAndCmdHint(t *testing.T) {
	homeDir, stateDir, wsDir := isolateV03Env(t)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	const secretVal = "M3A_Super_Secret_Never_Print_12345"
	t.Setenv("TEST_PRESENT_WARDCAGE_TOKEN", secretVal)
	t.Setenv("TEST_MISSING_WARDCAGE_TOKEN", "")

	cfgPath := filepath.Join(stateDir, "wardcage.yaml")
	cfgYAML := `version: 1
security:
  profile: guarded
  allowed_workspace_roots:
    - "` + filepath.ToSlash(wsDir) + `"
servers:
  github:
    transport: stdio
    injected_secrets:
      PRESENT_KEY: "env:TEST_PRESENT_WARDCAGE_TOKEN"
      MISSING_KEY: "env:TEST_MISSING_WARDCAGE_TOKEN"
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"doctor", "--config", cfgPath, "--home", homeDir, "--state-dir", stateDir, "--workspace", wsDir, "--non-interactive", "--json"}, nil, &out, &errBuf)
	if code != 3 {
		t.Fatalf("expected exit 3 (warn) for missing env:VAR_NAME, got %d\nout=%s\nerr=%s", code, out.String(), errBuf.String())
	}
	if strings.Contains(out.String(), secretVal) || strings.Contains(errBuf.String(), secretVal) {
		t.Fatalf("security violation: doctor printed env variable value!")
	}

	var docEnv struct {
		Checks []doctorCheckResult `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &docEnv); err != nil {
		t.Fatalf("unmarshal doctor json: %v", err)
	}
	var envCheck *doctorCheckResult
	for i := range docEnv.Checks {
		if docEnv.Checks[i].Name == "env_reachability" {
			envCheck = &docEnv.Checks[i]
			break
		}
	}
	if envCheck == nil || envCheck.Status != "warn" || !strings.Contains(envCheck.Message, "TEST_MISSING_WARDCAGE_TOKEN") {
		t.Fatalf("unexpected env_reachability check: %+v", envCheck)
	}
	if !strings.Contains(strings.Join(envCheck.Details, "\n"), "GUI IDE") {
		t.Fatalf("expected GUI IDE troubleshooting hint in details: %+v", envCheck.Details)
	}

	// Once variable is set, env_reachability passes (never printing value).
	t.Setenv("TEST_MISSING_WARDCAGE_TOKEN", "AnotherSecret_NeverPrint_67890")
	out.Reset()
	errBuf.Reset()
	_ = run([]string{"doctor", "--config", cfgPath, "--home", homeDir, "--state-dir", stateDir, "--workspace", wsDir, "--non-interactive", "--json"}, nil, &out, &errBuf)
	if strings.Contains(out.String(), "AnotherSecret_NeverPrint_67890") {
		t.Fatalf("security violation: doctor printed env variable value!")
	}
	if err := json.Unmarshal(out.Bytes(), &docEnv); err != nil {
		t.Fatal(err)
	}
	for _, c := range docEnv.Checks {
		if c.Name == "env_reachability" && c.Status != "pass" {
			t.Fatalf("expected env_reachability=pass after setting env var, got %+v", c)
		}
	}

	// Verify Windows .cmd forbidden character diagnostic hint helper.
	hintEn := appendWindowsCmdNodeHint(`probe stdio: sandbox: batch argument contains forbidden character (CR, LF, NUL, ", %, or !)`, i18n.EN)
	if !strings.Contains(hintEn, "node <entry.js>") {
		t.Fatalf("expected node <entry.js> hint in EN: %s", hintEn)
	}
	hintZh := appendWindowsCmdNodeHint(`probe stdio: sandbox: COMSPEC contains forbidden character`, i18n.ZH)
	if !strings.Contains(hintZh, "node <entry.js>") {
		t.Fatalf("expected node <entry.js> hint in ZH: %s", hintZh)
	}
}

func TestM3A_PolicyValidateExplainAllowAndCommentPreservingConverge(t *testing.T) {
	_, stateDir, wsDir := isolateV03Env(t)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(wsDir, "wardcage.yaml")
	validYAML := `# Top policy header
version: 1
security:
  # Keep strict posture
  profile: strict # inline strict comment
  default_action: deny
  allowed_workspace_roots:
    - "` + filepath.ToSlash(wsDir) + `"
servers:
  fs:
    transport: stdio
    allow_tools:
      - name: read_file # inline tool comment
        risk_level: low
        tags: ["read_fs"]
        path_arg_fields: ["path"]
        path_prefixes: ["` + filepath.ToSlash(wsDir) + `"]
        cel_condition: 'args.path.startsWith("` + filepath.ToSlash(wsDir) + `")'
      - name: write_file
        risk_level: medium
        tags: ["write_fs"]
        require_hitl: true
        path_arg_fields: ["path"]
        path_prefixes: ["` + filepath.ToSlash(wsDir) + `"]
`
	if err := os.WriteFile(cfgPath, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. `policy validate` passes on valid config (exit 0).
	var out, errBuf bytes.Buffer
	if c := runPolicyCommand(context.Background(), []string{"validate", "--config", cfgPath, "--json"}, &out, &errBuf); c != 0 {
		t.Fatalf("policy validate failed (%d): out=%s err=%s", c, out.String(), errBuf.String())
	}
	var valEnv struct {
		OK   bool `json:"ok"`
		Data struct {
			Valid bool `json:"valid"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &valEnv); err != nil || !valEnv.OK || !valEnv.Data.Valid {
		t.Fatalf("unexpected validate json: err=%v out=%s", err, out.String())
	}

	// Missing workspace root -> exit 1.
	badRootCfg := filepath.Join(wsDir, "bad-root.yaml")
	_ = os.WriteFile(badRootCfg, []byte("version: 1\nsecurity:\n  profile: strict\n  allowed_workspace_roots:\n    - "+filepath.ToSlash(filepath.Join(wsDir, "does-not-exist"))+"\n"), 0o600)
	out.Reset()
	errBuf.Reset()
	if c := runPolicyCommand(context.Background(), []string{"validate", "--config", badRootCfg, "--json"}, &out, &errBuf); c != 1 {
		t.Fatalf("expected exit 1 for missing workspace root, got %d", c)
	}

	// Invalid CEL -> exit 1.
	badCELCfg := filepath.Join(wsDir, "bad-cel.yaml")
	_ = os.WriteFile(badCELCfg, []byte("version: 1\nsecurity:\n  profile: strict\nservers:\n  fs:\n    transport: stdio\n    allow_tools:\n      - name: read_file\n        cel_condition: 'invalid_syntax(('\n"), 0o600)
	out.Reset()
	errBuf.Reset()
	if c := runPolicyCommand(context.Background(), []string{"validate", "--config", badCELCfg}, &out, &errBuf); c != 1 {
		t.Fatalf("expected exit 1 for invalid CEL, got %d", c)
	}

	// 2. `policy explain` ALLOW, HITL, DENY traces.
	safeFile := filepath.ToSlash(filepath.Join(wsDir, "hello.txt"))
	out.Reset()
	errBuf.Reset()
	if c := runPolicyCommand(context.Background(), []string{"explain", "--config", cfgPath, "--server", "fs", "--tool", "read_file", "--args", `{"path":"` + safeFile + `"}`, "--json"}, &out, &errBuf); c != 0 {
		t.Fatalf("policy explain ALLOW failed (%d): %s", c, errBuf.String())
	}
	var expEnv struct {
		OK   bool `json:"ok"`
		Data struct {
			Verdict    string               `json:"verdict"`
			ReasonCode string               `json:"reason_code"`
			Stages     []explainStageResult `json:"stages"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &expEnv); err != nil || expEnv.Data.Verdict != "ALLOW" || len(expEnv.Data.Stages) < 4 {
		t.Fatalf("unexpected explain ALLOW: err=%v out=%s", err, out.String())
	}

	// Explain DENY (CEL / path escape).
	out.Reset()
	errBuf.Reset()
	if c := runPolicyCommand(context.Background(), []string{"explain", "--config", cfgPath, "--server", "fs", "--tool", "read_file", "--args", `{"path":"/etc/passwd"}`, "--json"}, &out, &errBuf); c != 0 {
		t.Fatalf("policy explain DENY failed (%d): %s", c, errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &expEnv); err != nil || expEnv.Data.Verdict != "DENY" {
		t.Fatalf("expected DENY verdict, got err=%v out=%s", err, out.String())
	}

	// Explain HITL (tainted session + write_file).
	out.Reset()
	errBuf.Reset()
	if c := runPolicyCommand(context.Background(), []string{"explain", "--config", cfgPath, "--server", "fs", "--tool", "write_file", "--args", `{"path":"` + safeFile + `"}`, "--tainted", "TAINT_UNTRUSTED_EXTERNAL", "--json"}, &out, &errBuf); c != 0 {
		t.Fatalf("policy explain HITL failed (%d): %s", c, errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &expEnv); err != nil || expEnv.Data.Verdict != "HITL" {
		t.Fatalf("expected HITL verdict, got err=%v out=%s", err, out.String())
	}

	// Explain DENY for undeclared tool in strict mode.
	out.Reset()
	errBuf.Reset()
	if c := runPolicyCommand(context.Background(), []string{"explain", "--config", cfgPath, "--server", "fs", "--tool", "exec_shell", "--json"}, &out, &errBuf); c != 0 {
		t.Fatalf("policy explain undeclared failed (%d): %s", c, errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &expEnv); err != nil || expEnv.Data.Verdict != "DENY" {
		t.Fatalf("expected DENY for undeclared tool, got err=%v out=%s", err, out.String())
	}

	// 3. `policy allow` preview (no --apply) leaves file untouched, `--apply` preserves comments and records tx_id.
	out.Reset()
	errBuf.Reset()
	if c := runPolicyCommand(context.Background(), []string{
		"allow", "--config", cfgPath, "--state-dir", stateDir,
		"--server", "fs", "--tool", "list_dir", "--risk", "low", "--path-prefix", filepath.ToSlash(wsDir),
	}, &out, &errBuf); c != 0 {
		t.Fatalf("policy allow preview failed (%d): %s", c, errBuf.String())
	}
	if !strings.Contains(out.String(), "+") || !strings.Contains(out.String(), "list_dir") {
		t.Fatalf("expected unified diff preview for list_dir:\n%s", out.String())
	}
	afterAllowPreview, _ := os.ReadFile(cfgPath)
	if string(afterAllowPreview) != validYAML {
		t.Fatalf("policy allow without --apply mutated config")
	}

	out.Reset()
	errBuf.Reset()
	if c := runPolicyCommand(context.Background(), []string{
		"allow", "--config", cfgPath, "--state-dir", stateDir,
		"--server", "fs", "--tool", "list_dir", "--risk", "low", "--path-prefix", filepath.ToSlash(wsDir),
		"--apply", "--json",
	}, &out, &errBuf); c != 0 {
		t.Fatalf("policy allow --apply failed (%d): out=%s err=%s", c, out.String(), errBuf.String())
	}
	var allowEnv struct {
		OK   bool   `json:"ok"`
		TxID string `json:"tx_id"`
		Data struct {
			Applied bool `json:"applied"`
			Changed bool `json:"changed"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &allowEnv); err != nil || !allowEnv.OK || !allowEnv.Data.Applied || allowEnv.TxID == "" {
		t.Fatalf("unexpected policy allow --apply result: err=%v out=%s", err, out.String())
	}
	afterAllowApply, _ := os.ReadFile(cfgPath)
	for _, wantComment := range []string{"# Keep strict posture", "# inline strict comment", "# inline tool comment", "list_dir"} {
		if !strings.Contains(string(afterAllowApply), wantComment) {
			t.Fatalf("yaml.Node AST patch lost %q:\n%s", wantComment, string(afterAllowApply))
		}
	}

	// Verify rollback restores original bytes verbatim.
	out.Reset()
	errBuf.Reset()
	if c := runRollbackCommand(context.Background(), []string{"--tx", allowEnv.TxID, "--state-dir", stateDir, "--json"}, &out, &errBuf); c != 0 {
		t.Fatalf("rollback policy allow failed (%d): out=%s err=%s", c, out.String(), errBuf.String())
	}
	afterRollback, _ := os.ReadFile(cfgPath)
	if string(afterRollback) != validYAML {
		t.Fatalf("rollback did not restore original YAML verbatim")
	}

	// 4. `policy converge --apply` preserves section & inline comments via yaml.Node AST.
	dbPath := filepath.Join(stateDir, "ledger.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordObservation(context.Background(), store.ObservationInput{
		ServerID:     "fs",
		ToolName:     "stat_file",
		ArgShape:     "path",
		ServerKind:   store.ServerKindLocalResource,
		LastDecision: "ALLOW",
		InferredRisk: "low",
		InferredTags: []string{"read_fs"},
		ArgKeys:      []string{"path"},
		PathRoots:    []string{filepath.ToSlash(wsDir)},
	}); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	_ = st.Close()

	out.Reset()
	errBuf.Reset()
	if c := runPolicyCommand(context.Background(), []string{"converge", "--config", cfgPath, "--state-dir", stateDir, "--apply"}, &out, &errBuf); c != 0 {
		t.Fatalf("policy converge --apply failed (%d): out=%s err=%s", c, out.String(), errBuf.String())
	}
	afterConverge, _ := os.ReadFile(cfgPath)
	for _, wantComment := range []string{"# Keep strict posture", "# inline strict comment", "# inline tool comment", "stat_file"} {
		if !strings.Contains(string(afterConverge), wantComment) {
			t.Fatalf("policy converge lost comment or tool %q:\n%s", wantComment, string(afterConverge))
		}
	}
}

func TestM3A_DaemonReloadCommand(t *testing.T) {
	_, stateDir, wsDir := isolateV03Env(t)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(stateDir, "wardcage.yaml")
	cfgYAML := `version: 1
security:
  profile: guarded
  allowed_workspace_roots:
    - "` + filepath.ToSlash(wsDir) + `"
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Daemon stopped -> reload returns exit 1.
	var out, errBuf bytes.Buffer
	if c := runDaemonReload(context.Background(), []string{"--state-dir", stateDir, "--json"}, &out, &errBuf); c != 1 {
		t.Fatalf("expected exit 1 when daemon is stopped, got %d", c)
	}

	// 2. Start daemon with ConfigPath and invoke runDaemonReload.
	d, err := daemon.New(daemon.Options{
		Config:     cfg,
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Version:    version,
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.Start(runCtx); err != nil {
		t.Fatalf("d.Start: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	out.Reset()
	errBuf.Reset()
	if c := runDaemonReload(context.Background(), []string{"--state-dir", stateDir, "--json"}, &out, &errBuf); c != 0 {
		t.Fatalf("daemon reload --json failed (%d): out=%s err=%s", c, out.String(), errBuf.String())
	}
	assertNoControlTokenLeak(t, out.String())
	var relEnv struct {
		OK   bool `json:"ok"`
		Data struct {
			Status   string `json:"status"`
			Reloaded bool   `json:"reloaded"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &relEnv); err != nil || !relEnv.OK || !relEnv.Data.Reloaded || relEnv.Data.Status != "reloaded" {
		t.Fatalf("unexpected daemon reload --json response: err=%v out=%s", err, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if c := runDaemonReload(context.Background(), []string{"--state-dir", stateDir}, &out, &errBuf); c != 0 {
		t.Fatalf("daemon reload failed (%d): out=%s err=%s", c, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"status":"reloaded"`) {
		t.Fatalf("expected compact json output from daemon reload, got %q", out.String())
	}
}
