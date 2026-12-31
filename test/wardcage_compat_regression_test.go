package m0_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/proxy"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/taint"
	"github.com/yingzhongshuoqi/wardcage/internal/testutil"
	"gopkg.in/yaml.v3"
)

type compatSessionRecorder struct {
	mu        sync.Mutex
	sessionID string
}

func (r *compatSessionRecorder) GetSessionTaint(_ context.Context, sessionID string) (policy.TaintState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessionID == "" {
		r.sessionID = sessionID
	}
	return policy.TaintState{SessionID: sessionID}, nil
}

func (r *compatSessionRecorder) SetSessionTaint(_ context.Context, sessionID string, addFlags uint32, addTaints []string, reason string, clear bool) (policy.TaintState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessionID = sessionID
	return policy.TaintState{
		SessionID:    sessionID,
		TaintFlags:   addFlags,
		ActiveTaints: addTaints,
		TaintEpoch:   1,
		TaintReason:  reason,
	}, nil
}

func (r *compatSessionRecorder) firstSessionID() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessionID
}

func runWardCageCompatCLI(t *testing.T, binPath, workDir, stdinData string, extraEnv []string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	testutil.ConfigureNoWindowCmd(cmd)
	if workDir != "" {
		cmd.Dir = workDir
	}
	if stdinData != "" {
		cmd.Stdin = strings.NewReader(stdinData)
	}
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err == nil {
		return 0, outBuf.String(), errBuf.String()
	}
	var exitErr *exec.ExitError
	if ok := asExitError(err, &exitErr); ok {
		return exitErr.ExitCode(), outBuf.String(), errBuf.String()
	}
	t.Fatalf("exec %s %v failed unexpectedly: %v", binPath, args, err)
	return -1, "", ""
}

func asExitError(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}

func writeHookAllowConfig(t *testing.T, path, toolName string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	yamlBody := "version: 1\nsecurity:\n  default_action: deny\nservers:\n  fs:\n    transport: stdio\n    allow_tools:\n      - name: " + toolName + "\n        risk_level: low\n"
	if err := os.WriteFile(path, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("write config %s: %v", path, err)
	}
}

func hookPreDecision(t *testing.T, binPath, workDir, toolName string) (decision string, stderr string) {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"session_id": "compat-cfg-discovery",
		"tool_name":  "mcp__fs__" + toolName,
		"tool_input": map[string]any{},
	})
	code, out, errOut := runWardCageCompatCLI(t, binPath, workDir, string(payload), nil,
		"hook", "claude-code", "--event", "PreToolUse", "--lang", "en")
	if code != 0 {
		t.Fatalf("hook PreToolUse(%s) failed code=%d out=%q err=%q", toolName, code, out, errOut)
	}
	var parsed struct {
		HookSpecificOutput struct {
			PermissionDecision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &parsed); err != nil {
		t.Fatalf("hook stdout is not valid JSON (%v): %q", err, out)
	}
	return parsed.HookSpecificOutput.PermissionDecision, errOut
}

// TestWardCageCompat_EnvPrecedenceAndFallback verifies Requirement 1:
// WARDCAGE_* overrides MCP_GUARD_* when both are set, and unset WARDCAGE_* falls back to MCP_GUARD_*.
func TestWardCageCompat_EnvPrecedenceAndFallback(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", "")
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")
	t.Setenv("WARDCAGE_LANG", "")
	t.Setenv("MCP_GUARD_LANG", "")
	t.Setenv("WARDCAGE_SESSION_KEY", "")
	t.Setenv("MCP_GUARD_SESSION_KEY", "")

	t.Run("GetenvCompatHelper", func(t *testing.T) {
		t.Setenv("WARDCAGE_SAMPLE_KEY", "primary-val")
		t.Setenv("MCP_GUARD_SAMPLE_KEY", "legacy-val")
		if v, legacy := protocol.GetenvCompat("WARDCAGE_SAMPLE_KEY", "MCP_GUARD_SAMPLE_KEY"); v != "primary-val" || legacy {
			t.Fatalf("expected (primary-val, false), got (%q, %v)", v, legacy)
		}

		t.Setenv("WARDCAGE_SAMPLE_KEY", "")
		if v, legacy := protocol.GetenvCompat("WARDCAGE_SAMPLE_KEY", "MCP_GUARD_SAMPLE_KEY"); v != "legacy-val" || !legacy {
			t.Fatalf("expected (legacy-val, true), got (%q, %v)", v, legacy)
		}

		t.Setenv("MCP_GUARD_SAMPLE_KEY", "")
		if v, legacy := protocol.GetenvCompat("WARDCAGE_SAMPLE_KEY", "MCP_GUARD_SAMPLE_KEY"); v != "" || legacy {
			t.Fatalf("expected (\"\", false), got (%q, %v)", v, legacy)
		}
	})

	t.Run("WARDCAGE_LANG", func(t *testing.T) {
		t.Setenv("WARDCAGE_LANG", "zh")
		t.Setenv("MCP_GUARD_LANG", "en")
		if got, err := i18n.Resolve(""); err != nil || got != i18n.ZH {
			t.Fatalf("WARDCAGE_LANG override failed: got=%q err=%v", got, err)
		}

		t.Setenv("WARDCAGE_LANG", "")
		t.Setenv("MCP_GUARD_LANG", "zh")
		if got, err := i18n.Resolve(""); err != nil || got != i18n.ZH {
			t.Fatalf("MCP_GUARD_LANG fallback failed: got=%q err=%v", got, err)
		}
	})

	t.Run("WARDCAGE_STATE_DIR", func(t *testing.T) {
		primaryDir := filepath.Join(t.TempDir(), "primary-state")
		legacyDir := filepath.Join(t.TempDir(), "legacy-state")
		t.Setenv("WARDCAGE_STATE_DIR", primaryDir)
		t.Setenv("MCP_GUARD_STATE_DIR", legacyDir)

		got, _, _, err := config.ResolveStateDirWithCompat("")
		if err != nil || filepath.Clean(got) != filepath.Clean(primaryDir) {
			t.Fatalf("WARDCAGE_STATE_DIR override failed: got=%q want=%q err=%v", got, primaryDir, err)
		}

		t.Setenv("WARDCAGE_STATE_DIR", "")
		got, _, _, err = config.ResolveStateDirWithCompat("")
		if err != nil || filepath.Clean(got) != filepath.Clean(legacyDir) {
			t.Fatalf("MCP_GUARD_STATE_DIR fallback failed: got=%q want=%q err=%v", got, legacyDir, err)
		}
	})

	t.Run("WARDCAGE_CONFIG", func(t *testing.T) {
		binPath := testutil.BuildCLI(t)
		workDir := t.TempDir()
		primaryCfg := filepath.Join(t.TempDir(), "primary.yaml")
		legacyCfg := filepath.Join(t.TempDir(), "legacy.yaml")
		writeHookAllowConfig(t, primaryCfg, "primary_tool")
		writeHookAllowConfig(t, legacyCfg, "legacy_tool")

		t.Setenv("WARDCAGE_CONFIG", primaryCfg)
		t.Setenv("MCP_GUARD_CONFIG", legacyCfg)
		if dec, errOut := hookPreDecision(t, binPath, workDir, "primary_tool"); dec != "allow" || errOut != "" {
			t.Fatalf("WARDCAGE_CONFIG override expected allow & clean stderr, got dec=%q stderr=%q", dec, errOut)
		}
		if dec, _ := hookPreDecision(t, binPath, workDir, "legacy_tool"); dec != "deny" {
			t.Fatalf("WARDCAGE_CONFIG override should not load legacy_tool, got dec=%q", dec)
		}

		t.Setenv("WARDCAGE_CONFIG", "")
		dec, errOut := hookPreDecision(t, binPath, workDir, "legacy_tool")
		if dec != "allow" || !strings.Contains(errOut, "MCP_GUARD_CONFIG") {
			t.Fatalf("MCP_GUARD_CONFIG fallback expected allow & deprecation stderr, got dec=%q stderr=%q", dec, errOut)
		}
	})

	t.Run("WARDCAGE_SESSION_KEY", func(t *testing.T) {
		ws := t.TempDir()
		testExe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		cfg := config.DefaultConfig()
		cfg.Security.DefaultAction = config.DefaultActionDeny
		cfg.Security.NamespacePrefix = false
		cfg.Servers["s"] = config.ServerConfig{
			Transport:       "stdio",
			TrustOnFirstUse: true,
			UntrustedSource: true,
			AllowTools:      []config.AllowToolConfig{{Name: "echo_lossless", RiskLevel: "low"}},
		}

		runWithKey := func(primary, legacy string) string {
			t.Setenv("WARDCAGE_SESSION_KEY", primary)
			t.Setenv("MCP_GUARD_SESSION_KEY", legacy)

			rawOpts, _ := json.Marshal(testutil.MockStdioOptions{DefaultProtocolVersion: protocol.Version20250618})
			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			rec := &compatSessionRecorder{}

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				err := proxy.RunStdio(ctx, proxy.StdioOptions{
					ServerID:      "s",
					Config:        cfg,
					Standalone:    true,
					WorkspaceRoot: ws,
					Command:       testExe,
					Args:          []string{"-test.run=^$"},
					Env: []string{
						testutil.EnvMockStdioHelper + "=server",
						testutil.EnvMockStdioOpts + "=" + string(rawOpts),
					},
					PinStore:    scanner.NewMemoryPinStore(),
					TaintClient: rec,
					Stdin:       inR,
					Stdout:      outW,
					Stderr:      io.Discard,
				})
				_ = outW.Close()
				done <- err
			}()

			dec := json.NewDecoder(outR)
			_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
			var env protocol.JSONRPCEnvelope
			if derr := dec.Decode(&env); derr != nil {
				t.Fatalf("decode init: %v", derr)
			}
			_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
			_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
			if derr := dec.Decode(&env); derr != nil {
				t.Fatalf("decode tools/list: %v", derr)
			}
			_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_lossless"}}`+"\n")
			if derr := dec.Decode(&env); derr != nil {
				t.Fatalf("decode tools/call: %v", derr)
			}
			_ = inW.Close()
			if rerr := <-done; rerr != nil {
				t.Fatalf("RunStdio failed: %v", rerr)
			}
			return rec.firstSessionID()
		}

		wantPrimary, err := proxy.DeriveCurrentSessionID("wardcage-sess-key-01", ws)
		if err != nil {
			t.Fatalf("DeriveCurrentSessionID(primary): %v", err)
		}
		wantLegacy, err := proxy.DeriveCurrentSessionID("legacy-sess-key-02", ws)
		if err != nil {
			t.Fatalf("DeriveCurrentSessionID(legacy): %v", err)
		}

		if got := runWithKey("wardcage-sess-key-01", "legacy-sess-key-02"); got != wantPrimary {
			t.Fatalf("WARDCAGE_SESSION_KEY override failed: got %q, want %q", got, wantPrimary)
		}
		if got := runWithKey("", "legacy-sess-key-02"); got != wantLegacy {
			t.Fatalf("MCP_GUARD_SESSION_KEY fallback failed: got %q, want %q", got, wantLegacy)
		}
	})
}

// TestWardCageCompat_LegacyConfigAndStateDirDiscovery verifies Requirement 2:
// config auto-discovery precedence, ~/.mcp-guard state dir fallback & migration hint, and IPC socket path.
func TestWardCageCompat_LegacyConfigAndStateDirDiscovery(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", "")
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")
	t.Setenv("WARDCAGE_LANG", "en")
	t.Setenv("MCP_GUARD_LANG", "")

	t.Run("StateDirLegacyFallbackAndMigrationHint", func(t *testing.T) {
		subHome := t.TempDir()
		t.Setenv("HOME", subHome)
		t.Setenv("USERPROFILE", subHome)
		t.Setenv("WARDCAGE_STATE_DIR", "")
		t.Setenv("MCP_GUARD_STATE_DIR", "")

		legacyDir := filepath.Join(subHome, ".mcp-guard")
		primaryDir := filepath.Join(subHome, ".wardcage")

		if err := os.MkdirAll(legacyDir, 0o700); err != nil {
			t.Fatalf("mkdir legacyDir: %v", err)
		}
		got, usedLegacy, hint, err := config.ResolveStateDirWithCompat("")
		if err != nil {
			t.Fatalf("ResolveStateDirWithCompat(legacy only): %v", err)
		}
		if !usedLegacy || filepath.Clean(got) != filepath.Clean(legacyDir) || strings.TrimSpace(hint) == "" {
			t.Fatalf("expected legacy fallback (%q, true, non-empty hint), got (%q, %v, %q)", legacyDir, got, usedLegacy, hint)
		}

		if err := os.MkdirAll(primaryDir, 0o700); err != nil {
			t.Fatalf("mkdir primaryDir: %v", err)
		}
		got, usedLegacy, hint, err = config.ResolveStateDirWithCompat("")
		if err != nil {
			t.Fatalf("ResolveStateDirWithCompat(primary present): %v", err)
		}
		if usedLegacy || filepath.Clean(got) != filepath.Clean(primaryDir) || hint != "" {
			t.Fatalf("expected primary dir (%q, false, empty hint), got (%q, %v, %q)", primaryDir, got, usedLegacy, hint)
		}

		// Verify IPC Listen channel uses wardcage-control naming on both Windows and Unix.
		shortState := t.TempDir()
		ln, lerr := ipc.Listen(shortState)
		if lerr != nil {
			t.Fatalf("ipc.Listen(%q): %v", shortState, lerr)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		if runtime.GOOS == "windows" {
			if !strings.HasPrefix(addr, `\\.\pipe\wardcage-control-`) {
				t.Fatalf("unexpected Windows IPC pipe addr: %q", addr)
			}
		} else if !strings.Contains(addr, "wardcage-control.sock") && !strings.Contains(addr, "wardcage-") {
			t.Fatalf("unexpected Unix IPC socket addr: %q", addr)
		}
	})

	t.Run("ConfigAutoDiscoveryPrecedence", func(t *testing.T) {
		binPath := testutil.BuildCLI(t)
		discHome := t.TempDir()
		workDir := t.TempDir()
		stateDir := filepath.Join(discHome, ".wardcage")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatalf("mkdir stateDir: %v", err)
		}

		t.Setenv("HOME", discHome)
		t.Setenv("USERPROFILE", discHome)
		t.Setenv("WARDCAGE_STATE_DIR", stateDir)
		t.Setenv("MCP_GUARD_STATE_DIR", "")
		t.Setenv("WARDCAGE_CONFIG", "")
		t.Setenv("MCP_GUARD_CONFIG", "")

		// Ordered lowest -> highest precedence:
		// <stateDir>/mcp-guard.yaml < <stateDir>/wardcage.yaml < ./.mcp-guard.yaml < ./mcp-guard.yaml < ./.wardcage.yaml < ./wardcage.yaml
		steps := []struct {
			name       string
			path       string
			tool       string
			wantLegacy bool
		}{
			{name: "state_legacy", path: filepath.Join(stateDir, "mcp-guard.yaml"), tool: "tool_s6", wantLegacy: true},
			{name: "state_primary", path: filepath.Join(stateDir, "wardcage.yaml"), tool: "tool_s5", wantLegacy: false},
			{name: "cwd_dot_legacy", path: filepath.Join(workDir, ".mcp-guard.yaml"), tool: "tool_s4", wantLegacy: true},
			{name: "cwd_legacy", path: filepath.Join(workDir, "mcp-guard.yaml"), tool: "tool_s3", wantLegacy: true},
			{name: "cwd_dot_primary", path: filepath.Join(workDir, ".wardcage.yaml"), tool: "tool_s2", wantLegacy: false},
			{name: "cwd_primary", path: filepath.Join(workDir, "wardcage.yaml"), tool: "tool_s1", wantLegacy: false},
		}

		for i, s := range steps {
			writeHookAllowConfig(t, s.path, s.tool)
			dec, errOut := hookPreDecision(t, binPath, workDir, s.tool)
			if dec != "allow" {
				t.Fatalf("step %s: expected %s allow, got %q (stderr=%q)", s.name, s.tool, dec, errOut)
			}
			if s.wantLegacy && !strings.Contains(errOut, "deprecation warning") {
				t.Fatalf("step %s: expected deprecation warning on stderr, got %q", s.name, errOut)
			}
			if !s.wantLegacy && errOut != "" {
				t.Fatalf("step %s: expected empty stderr for primary config, got %q", s.name, errOut)
			}
			if i > 0 {
				prevDec, _ := hookPreDecision(t, binPath, workDir, steps[i-1].tool)
				if prevDec != "deny" {
					t.Fatalf("step %s: expected lower-precedence %s to be shadowed (deny), got %q", s.name, steps[i-1].tool, prevDec)
				}
			}
		}
	})
}

// TestWardCageCompat_Argv0ShimBehavior verifies Requirement 3:
// invoking the binary as `mcp-guard` / `mcp-guard.exe` writes ONLY clean command output / valid JSON
// to stdout while emitting the single-line deprecation warning to stderr.
func TestWardCageCompat_Argv0ShimBehavior(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	homeDir := t.TempDir()
	workDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")
	t.Setenv("WARDCAGE_LANG", "en")
	t.Setenv("MCP_GUARD_LANG", "")

	aliasDir := t.TempDir()
	aliasName := "mcp-guard"
	if runtime.GOOS == "windows" {
		aliasName = "mcp-guard.exe"
	}
	aliasPath := filepath.Join(aliasDir, aliasName)
	binBytes, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read built binary: %v", err)
	}
	if err := os.WriteFile(aliasPath, binBytes, 0o755); err != nil {
		t.Fatalf("write argv0 alias binary: %v", err)
	}

	assertSingleLineDeprecation := func(t *testing.T, stdout, stderr string) {
		t.Helper()
		if strings.Contains(stdout, "deprecation warning") || strings.Contains(stdout, "已弃用") {
			t.Fatalf("stdout MUST NOT contain deprecation text, got: %q", stdout)
		}
		lines := strings.Split(strings.TrimSpace(stderr), "\n")
		if len(lines) != 1 || !strings.Contains(lines[0], "mcp-guard") || !strings.Contains(lines[0], "wardcage") {
			t.Fatalf("expected single-line deprecation warning on stderr, got: %q", stderr)
		}
	}

	t.Run("Version", func(t *testing.T) {
		code, out, errOut := runWardCageCompatCLI(t, aliasPath, workDir, "", nil, "--version")
		if code != 0 || !strings.Contains(out, "wardcage 0.4.0") {
			t.Fatalf("argv0 --version failed: code=%d out=%q err=%q", code, out, errOut)
		}
		assertSingleLineDeprecation(t, out, errOut)
	})

	t.Run("UpperCaseExe", func(t *testing.T) {
		upperPath := filepath.Join(t.TempDir(), "MCP-GUARD.EXE")
		if err := os.WriteFile(upperPath, binBytes, 0o755); err != nil {
			t.Fatalf("write uppercase argv0 alias binary: %v", err)
		}
		code, out, errOut := runWardCageCompatCLI(t, upperPath, workDir, "", nil, "--version")
		if code != 0 || !strings.Contains(out, "wardcage 0.4.0") {
			t.Fatalf("uppercase argv0 --version failed: code=%d out=%q err=%q", code, out, errOut)
		}
		assertSingleLineDeprecation(t, out, errOut)
	})

	t.Run("HookJSON", func(t *testing.T) {
		cfgPath := filepath.Join(workDir, "wardcage.yaml")
		writeHookAllowConfig(t, cfgPath, "read_file")
		hookIn := `{"session_id":"argv0-hook","tool_name":"mcp__fs__read_file","tool_input":{}}`
		code, out, errOut := runWardCageCompatCLI(t, aliasPath, workDir, hookIn, nil,
			"hook", "claude-code", "--event", "PreToolUse", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("argv0 hook failed: code=%d out=%q err=%q", code, out, errOut)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &doc); err != nil {
			t.Fatalf("argv0 hook stdout must be pure valid JSON (%v): %q", err, out)
		}
		assertSingleLineDeprecation(t, out, errOut)
	})

	t.Run("ScanJSON", func(t *testing.T) {
		mcpCfg := filepath.Join(workDir, ".mcp.json")
		if err := os.WriteFile(mcpCfg, []byte(`{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","./work"]}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runWardCageCompatCLI(t, aliasPath, workDir, "", nil,
			"scan", "--format", "json", "--paths", mcpCfg)
		if code != 0 {
			t.Fatalf("argv0 scan --format json failed: code=%d out=%q err=%q", code, out, errOut)
		}
		var report scanner.ConfigScanReport
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatalf("argv0 scan stdout must be pure valid JSON (%v): %q", err, out)
		}
		if report.Summary.FilesScanned != 1 {
			t.Fatalf("unexpected scan summary: %+v", report.Summary)
		}
		assertSingleLineDeprecation(t, out, errOut)
	})
}

// TestWardCageCompat_CrossGenScanWrapAndUnwrap verifies Requirement 4:
// legacy `mcp-guard wrap` entries are recognized by ScanConfig, skipped by WrapConfig,
// and cleanly restored by UnwrapConfig (both command unwrap and --from-backup).
func TestWardCageCompat_CrossGenScanWrapAndUnwrap(t *testing.T) {
	homeDir := t.TempDir()
	workDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", filepath.Join(homeDir, ".wardcage"))
	t.Setenv("MCP_GUARD_STATE_DIR", "")

	// Configure a Lethal Trifecta (filesystem + fetch + slack) where all three are wrapped
	// using legacy `mcp-guard wrap`, plus a separate file with mixed legacy + bare servers.
	trifectaPath := filepath.Join(workDir, ".mcp.json")
	trifectaContent := `{
  "mcpServers": {
    "legacy_fs": {
      "command": "mcp-guard",
      "args": ["wrap", "--server-id", "legacy_fs", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "./work"]
    },
    "legacy_fetch": {
      "command": "mcp-guard.exe",
      "args": ["wrap", "--server-id", "legacy_fetch", "--", "uvx", "mcp-server-fetch"]
    },
    "legacy_slack": {
      "command": "/usr/local/bin/mcp-guard",
      "args": ["wrap", "--server-id", "legacy_slack", "--", "npx", "-y", "@modelcontextprotocol/server-slack"]
    }
  }
}
`
	if err := os.WriteFile(trifectaPath, []byte(trifectaContent), 0o600); err != nil {
		t.Fatal(err)
	}

	scanRep, err := scanner.ScanConfig(scanner.ConfigScanOptions{Paths: []string{trifectaPath}})
	if err != nil {
		t.Fatalf("ScanConfig(legacy wrapped): %v", err)
	}
	if scanRep.LethalTrifecta != nil && scanRep.LethalTrifecta.Detected {
		t.Fatalf("legacy mcp-guard wrap servers must NOT trigger false LETHAL_TRIFECTA_RISK: %+v", scanRep.LethalTrifecta)
	}
	for _, f := range scanRep.Findings {
		if f.RuleID == scanner.ConfigRuleUnwrappedServer || f.RuleID == scanner.ConfigRuleLethalTrifecta {
			t.Fatalf("unexpected finding on legacy-wrapped server: %+v", f)
		}
	}

	// Mixed config: one legacy wrapped server + one bare server.
	mixedPath := filepath.Join(t.TempDir(), "mixed.mcp.json")
	mixedOriginal := `{
  "mcpServers": {
    "legacy_fs": {
      "command": "mcp-guard",
      "args": ["wrap", "--server-id", "legacy_fs", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "./work"]
    },
    "bare_fetch": {
      "command": "uvx",
      "args": ["mcp-server-fetch"]
    }
  }
}
`
	if err := os.WriteFile(mixedPath, []byte(mixedOriginal), 0o600); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(t.TempDir(), "backups")
	wrapRep, err := scanner.WrapConfig(scanner.WrapConfigOptions{
		Path:       mixedPath,
		BinaryPath: "wardcage",
		BackupDir:  backupDir,
	})
	if err != nil {
		t.Fatalf("WrapConfig(mixed): %v", err)
	}
	if len(wrapRep.Files) != 1 || !wrapRep.Files[0].Changed {
		t.Fatalf("expected 1 changed file, got %+v", wrapRep.Files)
	}
	if len(wrapRep.Files[0].SkippedServers) != 1 || wrapRep.Files[0].SkippedServers[0] != "legacy_fs" {
		t.Fatalf("expected legacy_fs skipped (no double wrap), got %+v", wrapRep.Files[0].SkippedServers)
	}
	if len(wrapRep.Files[0].WrappedServers) != 1 || wrapRep.Files[0].WrappedServers[0] != "bare_fetch" {
		t.Fatalf("expected bare_fetch wrapped, got %+v", wrapRep.Files[0].WrappedServers)
	}
	if !strings.Contains(wrapRep.Files[0].BackupPath, ".wardcage.bak") {
		t.Fatalf("expected .wardcage.bak backup suffix, got %q", wrapRep.Files[0].BackupPath)
	}

	// Deterministic command unwrap cleans both legacy mcp-guard and wardcage wrappers.
	unwrapRep, err := scanner.UnwrapConfig(scanner.UnwrapConfigOptions{Path: mixedPath})
	if err != nil {
		t.Fatalf("UnwrapConfig(mixed): %v", err)
	}
	if len(unwrapRep.Files) != 1 || len(unwrapRep.Files[0].UnwrappedServers) != 2 {
		t.Fatalf("expected both servers unwrapped, got %+v", unwrapRep.Files)
	}
	afterRaw, err := os.ReadFile(mixedPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterRaw), "--server-id") || strings.Contains(string(afterRaw), "mcp-guard") || strings.Contains(string(afterRaw), "wardcage") {
		t.Fatalf("unwrapped config still contains wrapper markers:\n%s", string(afterRaw))
	}
	if !strings.Contains(string(afterRaw), `"command": "npx"`) || !strings.Contains(string(afterRaw), `"command": "uvx"`) {
		t.Fatalf("unwrapped config lost original commands:\n%s", string(afterRaw))
	}

	// Test --from-backup with legacy .mcp-guard.bak and cross-gen timestamp selection (.wardcage.bak).
	t.Run("FromBackupLegacyAndWardCage", func(t *testing.T) {
		cfgDir := t.TempDir()
		targetCfg := filepath.Join(cfgDir, "claude.json")
		if err := os.WriteFile(targetCfg, []byte(`{"mcpServers":{"s":{"command":"wardcage","args":["wrap","--","npx"]}}}`), 0o600); err != nil {
			t.Fatal(err)
		}

		legacyBak := filepath.Join(cfgDir, "claude.json.20260101T000000Z.mcp-guard.bak")
		legacyWant := `{"mcpServers":{"s":{"command":"npx","args":["from-legacy-bak"]}}}`
		if err := os.WriteFile(legacyBak, []byte(legacyWant), 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := scanner.UnwrapConfig(scanner.UnwrapConfigOptions{
			Path:       targetCfg,
			FromBackup: true,
		}); err != nil {
			t.Fatalf("UnwrapConfig(--from-backup legacy): %v", err)
		}
		got, _ := os.ReadFile(targetCfg)
		if string(got) != legacyWant {
			t.Fatalf("expected restore from .mcp-guard.bak %q, got %q", legacyWant, string(got))
		}

		// Now add a newer .wardcage.bak and verify it takes precedence over older .mcp-guard.bak.
		newerBak := filepath.Join(cfgDir, "claude.json.20260201T000000Z.wardcage.bak")
		newerWant := `{"mcpServers":{"s":{"command":"npx","args":["from-wardcage-bak"]}}}`
		if err := os.WriteFile(newerBak, []byte(newerWant), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := scanner.UnwrapConfig(scanner.UnwrapConfigOptions{
			Path:       targetCfg,
			FromBackup: true,
		}); err != nil {
			t.Fatalf("UnwrapConfig(--from-backup wardcage): %v", err)
		}
		got2, _ := os.ReadFile(targetCfg)
		if string(got2) != newerWant {
			t.Fatalf("expected restore from newer .wardcage.bak %q, got %q", newerWant, string(got2))
		}
	})
}

// TestWardCageCompat_CrossTransportHeaderAndUnchangedFence verifies Requirement 5:
// HTTP proxy accepts X-WardCage-Session-Key and falls back to X-MCP-Guard-Session-Key;
// redaction emits [REDACTED_BY_WARDCAGE], truncation emits [TRUNCATED_BY_WARDCAGE],
// and untrusted fencing strictly preserves [MCP_UNTRUSTED_DATA ...] and [/MCP_UNTRUSTED_DATA].
func TestWardCageCompat_CrossTransportHeaderAndUnchangedFence(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)

	upstream := testutil.NewMockHTTPServer(testutil.MockHTTPOptions{})
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Security.DefaultAction = config.DefaultActionDeny
	cfg.Security.NamespacePrefix = false
	cfg.Servers["srv"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL(),
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		UntrustedSource:      true,
		AllowTools:           []config.AllowToolConfig{{Name: "echo", RiskLevel: "low"}},
	}

	handler := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{Config: cfg, Standalone: true})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	initWithHeader := func(headers map[string]string) string {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp/srv",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /mcp/srv: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("initialize status=%d body=%s", resp.StatusCode, string(body))
		}
		mcpSID := resp.Header.Get("Mcp-Session-Id")
		derived, _, ok := handler.GetSessionInfo(mcpSID)
		if !ok {
			t.Fatalf("missing session info for %q", mcpSID)
		}
		return derived
	}

	wantPrimary, err := proxy.DeriveCurrentSessionID("primary-http-key", "")
	if err != nil {
		t.Fatalf("DeriveCurrentSessionID: %v", err)
	}
	wantLegacy, err := proxy.DeriveCurrentSessionID("legacy-http-key", "")
	if err != nil {
		t.Fatalf("DeriveCurrentSessionID: %v", err)
	}

	if got := initWithHeader(map[string]string{
		"X-WardCage-Session-Key":  "primary-http-key",
		"X-MCP-Guard-Session-Key": "legacy-http-key",
	}); got != wantPrimary {
		t.Fatalf("X-WardCage-Session-Key override mismatch: got %q, want %q", got, wantPrimary)
	}
	if got := initWithHeader(map[string]string{
		"X-MCP-Guard-Session-Key": "legacy-http-key",
	}); got != wantLegacy {
		t.Fatalf("X-MCP-Guard-Session-Key fallback mismatch: got %q, want %q", got, wantLegacy)
	}

	// Verify outbound redaction, truncation, and unchanged untrusted data fence constants.
	if policy.RedactedPlaceholder != "[REDACTED_BY_WARDCAGE]" {
		t.Fatalf("RedactedPlaceholder = %q, want [REDACTED_BY_WARDCAGE]", policy.RedactedPlaceholder)
	}
	var leaks []policy.SecretLeakEvent
	redactor := policy.NewRedactor(nil, func(ev policy.SecretLeakEvent) {
		leaks = append(leaks, ev)
	})
	redacted, didRedact := redactor.RedactString("srv", "sess", "tools/call", "$.text", "token=AKIA47CR9X2M8Q5ZLPNW")
	if !didRedact || len(leaks) == 0 || !strings.Contains(redacted, "[REDACTED_BY_WARDCAGE]") {
		t.Fatalf("RedactString did not emit [REDACTED_BY_WARDCAGE]: didRedact=%v redacted=%q leaks=%+v", didRedact, redacted, leaks)
	}

	if taint.TruncatedMarker != "[TRUNCATED_BY_WARDCAGE]" {
		t.Fatalf("TruncatedMarker = %q, want [TRUNCATED_BY_WARDCAGE]", taint.TruncatedMarker)
	}
	truncOut, wasTrunc := taint.TruncateUTF8(strings.Repeat("a", 200), 64)
	if !wasTrunc || !strings.HasSuffix(truncOut, "[TRUNCATED_BY_WARDCAGE]") {
		t.Fatalf("TruncateUTF8 did not emit [TRUNCATED_BY_WARDCAGE]: trunc=%v out=%q", wasTrunc, truncOut)
	}

	fenced := taint.FenceUntrustedData("web", "fetch_page", "hello [/MCP_UNTRUSTED_DATA] world")
	if !strings.HasPrefix(fenced, `[MCP_UNTRUSTED_DATA server="web" tool="fetch_page"]`+"\n") ||
		!strings.HasSuffix(fenced, "\n[/MCP_UNTRUSTED_DATA]") ||
		!strings.Contains(fenced, `[\u002fMCP_UNTRUSTED_DATA]`) {
		t.Fatalf("untrusted data fence altered unexpectedly: %q", fenced)
	}
}

// TestWardCageCompat_TrustBaselineAndManifests verifies Requirement 6:
// SECURITY.md, .claude-plugin/plugin.json, .goreleaser.yaml, and .github/workflows/release.yml.
func TestWardCageCompat_TrustBaselineAndManifests(t *testing.T) {
	root, err := testutil.FindRepoRoot()
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}

	t.Run("SecurityMD", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "SECURITY.md"))
		if err != nil {
			t.Fatalf("read SECURITY.md: %v", err)
		}
		txt := string(raw)
		for _, want := range []string{
			"Privacy & Zero-Telemetry Pledge",
			"Zero Default Outbound Connections",
			"yingzhongshuoqi/wardcage/security/advisories/new",
			"0.3.x",
		} {
			if !strings.Contains(txt, want) {
				t.Fatalf("SECURITY.md missing %q", want)
			}
		}
	})

	t.Run("ClaudePlugin", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, ".claude-plugin", "plugin.json"))
		if err != nil {
			t.Fatalf("read .claude-plugin/plugin.json: %v", err)
		}
		var doc struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			License string `json:"license"`
			Hooks   map[string][]struct {
				Hooks []struct {
					Command string `json:"command"`
				} `json:"hooks"`
			} `json:"hooks"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal plugin.json: %v", err)
		}
		if doc.Name != "wardcage" || doc.Version != "0.4.0" || doc.License != "Apache-2.0" {
			t.Fatalf("unexpected plugin.json metadata: %+v", doc)
		}
		if !strings.Contains(string(raw), "wardcage hook ") {
			t.Fatalf(".claude-plugin/plugin.json missing wardcage hook command")
		}
	})

	t.Run("GoReleaser", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, ".goreleaser.yaml"))
		if err != nil {
			t.Fatalf("read .goreleaser.yaml: %v", err)
		}
		var doc struct {
			Version     int    `yaml:"version"`
			ProjectName string `yaml:"project_name"`
			Builds      []struct {
				ID     string `yaml:"id"`
				Main   string `yaml:"main"`
				Binary string `yaml:"binary"`
			} `yaml:"builds"`
			SBOMs any `yaml:"sboms"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal .goreleaser.yaml: %v", err)
		}
		if doc.Version != 2 || doc.ProjectName != "wardcage" {
			t.Fatalf("unexpected goreleaser header: version=%d project_name=%q", doc.Version, doc.ProjectName)
		}
		if len(doc.Builds) == 0 || doc.Builds[0].Main != "./cmd/wardcage" || doc.Builds[0].Binary != "wardcage" {
			t.Fatalf("unexpected goreleaser builds: %+v", doc.Builds)
		}
		if doc.SBOMs != nil || strings.Contains(strings.ToLower(string(raw)), "syft") {
			t.Fatalf(".goreleaser.yaml must NOT configure unconfigured syft/sboms step")
		}
	})

	t.Run("ReleaseWorkflow", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
		if err != nil {
			t.Fatalf("read .github/workflows/release.yml: %v", err)
		}
		txt := string(raw)
		for _, want := range []string{
			"id-token: write",
			"attestations: write",
			"actions/attest-build-provenance@v2",
			"subject-checksums: ./dist/SHA256SUMS.txt",
		} {
			if !strings.Contains(txt, want) {
				t.Fatalf(".github/workflows/release.yml missing %q", want)
			}
		}
	})
}
