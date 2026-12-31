package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

func TestWave2VersionAndBilingualHelp(t *testing.T) {
	// Build binary BEFORE overriding HOME so `go build` reuses the host Go module cache
	// instead of downloading read-only modules into t.TempDir() on Linux.
	binName := "wardcage-w2-test"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	configureNoWindowCLICmd(buildCmd)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/wardcage failed: %v\n%s", err, string(out))
	}

	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")

	// 1. In-process --version reports 0.4.0
	for _, args := range [][]string{{"--version"}, {"version"}, {"-v"}} {
		var out, errBuf bytes.Buffer
		if code := run(args, nil, &out, &errBuf); code != 0 {
			t.Fatalf("run(%v): exit=%d stderr=%q", args, code, errBuf.String())
		}
		if !strings.Contains(out.String(), "wardcage 0.4.0 ") {
			t.Fatalf("run(%v): expected version 0.4.0, got %q", args, out.String())
		}
	}

	// 2. Bilingual top-level usage & subcommand help list all Wave 2 commands.
	for _, lang := range []string{"zh", "en"} {
		var out, errBuf bytes.Buffer
		if code := run([]string{"--lang", lang, "--help"}, nil, &out, &errBuf); code != 0 {
			t.Fatalf("--lang %s --help: exit=%d stderr=%q", lang, code, errBuf.String())
		}
		for _, want := range []string{"wrap-config", "unwrap", "hook", "scan", "trust", "--diff", "--fail-on", "--format sarif"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("--lang %s help missing %q:\n%s", lang, want, out.String())
			}
		}
	}

	for _, sub := range []string{"wrap-config", "unwrap", "hook", "scan", "trust"} {
		var out, errBuf bytes.Buffer
		if code := run([]string{"help", sub}, nil, &out, &errBuf); code != 0 {
			t.Fatalf("help %s: exit=%d stderr=%q", sub, code, errBuf.String())
		}
		if errBuf.Len() != 0 || out.Len() == 0 {
			t.Fatalf("help %s unexpected output: out=%q err=%q", sub, out.String(), errBuf.String())
		}
	}

	// 3. Compiled binary `--version` check with configureNoWindowCLICmd in same function body.
	verCmd := exec.Command(binPath, "--version")
	configureNoWindowCLICmd(verCmd)
	var verOut, verErr bytes.Buffer
	verCmd.Stdout = &verOut
	verCmd.Stderr = &verErr
	if err := verCmd.Run(); err != nil {
		t.Fatalf("compiled binary --version failed: %v stderr=%q", err, verErr.String())
	}
	if !strings.Contains(verOut.String(), "wardcage 0.4.0 ") {
		t.Fatalf("compiled binary --version expected 0.4.0, got %q", verOut.String())
	}
}

func TestWave2ScanSARIFAndFailOnExitCodes(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")

	// 1. Clean wrapped workspace: --fail-on high exits 0 with valid SARIF 2.1.0 and 0 results.
	cleanWS := t.TempDir()
	wrappedCfg := `{
  "mcpServers": {
    "fs_safe": {
      "command": "wardcage",
      "args": ["wrap", "--server-id", "fs_safe", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "./work"]
    }
  }
}`
	if err := os.WriteFile(filepath.Join(cleanWS, ".mcp.json"), []byte(wrappedCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var cleanOut, cleanErr bytes.Buffer
	code := run([]string{"scan", "--format", "sarif", "--fail-on", "high", "--workspace", cleanWS}, nil, &cleanOut, &cleanErr)
	if code != 0 {
		t.Fatalf("clean workspace scan --fail-on high: expected exit 0, got %d stderr=%q", code, cleanErr.String())
	}
	if cleanErr.Len() != 0 {
		t.Fatalf("expected empty stderr on sarif scan, got %q", cleanErr.String())
	}

	var cleanSARIF struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					Rules   []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(cleanOut.Bytes(), &cleanSARIF); err != nil {
		t.Fatalf("unmarshal clean SARIF: %v\n%s", err, cleanOut.String())
	}
	if cleanSARIF.Version != "2.1.0" || !strings.Contains(cleanSARIF.Schema, "sarif-2.1.0.json") {
		t.Fatalf("unexpected SARIF version/schema: %+v", cleanSARIF)
	}
	if len(cleanSARIF.Runs) != 1 || cleanSARIF.Runs[0].Tool.Driver.Name != "wardcage" || cleanSARIF.Runs[0].Tool.Driver.Version != "0.4.0" {
		t.Fatalf("unexpected SARIF driver: %+v", cleanSARIF.Runs)
	}
	if len(cleanSARIF.Runs[0].Tool.Driver.Rules) < 4 || len(cleanSARIF.Runs[0].Results) != 0 {
		t.Fatalf("unexpected SARIF rules/results for clean workspace: rules=%d results=%d",
			len(cleanSARIF.Runs[0].Tool.Driver.Rules), len(cleanSARIF.Runs[0].Results))
	}

	// 2. Medium-only workspace (UNWRAPPED_SERVER only): --fail-on high -> 0, --fail-on medium -> 1.
	medWS := t.TempDir()
	medCfg := `{
  "mcpServers": {
    "local_echo": {
      "command": "node",
      "args": ["echo-mcp.js"]
    }
  }
}`
	if err := os.WriteFile(filepath.Join(medWS, ".mcp.json"), []byte(medCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var medOut, medErr bytes.Buffer
	if c := run([]string{"scan", "--format", "sarif", "--fail-on", "high", "--workspace", medWS}, nil, &medOut, &medErr); c != 0 {
		t.Fatalf("medium-only --fail-on high: expected 0, got %d stderr=%q", c, medErr.String())
	}
	medOut.Reset()
	medErr.Reset()
	if c := run([]string{"scan", "--format", "sarif", "--fail-on", "medium", "--workspace", medWS}, nil, &medOut, &medErr); c != 1 {
		t.Fatalf("medium-only --fail-on medium: expected 1, got %d stderr=%q", c, medErr.String())
	}

	// 3. Risky workspace (PLAINTEXT_SECRET + BROAD_ROOT_MOUNT + LETHAL_TRIFECTA_RISK): --fail-on high -> exit 1 with SARIF output.
	riskyWS := t.TempDir()
	riskyCfg := `{
  "mcpServers": {
    "fs_bare": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
      "env": {
        "OPENAI_API_KEY": "sk-proj-Wave2SecretTestValue123456"
      }
    },
    "github_bare": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"]
    }
  }
}`
	if err := os.WriteFile(filepath.Join(riskyWS, ".mcp.json"), []byte(riskyCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var riskyOut, riskyErr bytes.Buffer
	if c := run([]string{"scan", "--format", "sarif", "--fail-on", "high", "--workspace", riskyWS}, nil, &riskyOut, &riskyErr); c != 1 {
		t.Fatalf("risky workspace --fail-on high: expected exit 1, got %d stderr=%q", c, riskyErr.String())
	}
	if strings.Contains(riskyOut.String(), "sk-proj-Wave2SecretTestValue123456") {
		t.Fatalf("SARIF output leaked plaintext secret")
	}
	var riskySARIF struct {
		Runs []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(riskyOut.Bytes(), &riskySARIF); err != nil {
		t.Fatalf("unmarshal risky SARIF: %v\n%s", err, riskyOut.String())
	}
	if len(riskySARIF.Runs) != 1 || len(riskySARIF.Runs[0].Results) == 0 {
		t.Fatalf("expected SARIF results for risky workspace, got %+v", riskySARIF)
	}
	foundTrifecta := false
	for _, r := range riskySARIF.Runs[0].Results {
		if r.RuleID == "LETHAL_TRIFECTA_RISK" && r.Level == "error" {
			foundTrifecta = true
		}
	}
	if !foundTrifecta {
		t.Fatalf("expected LETHAL_TRIFECTA_RISK in SARIF results, got %+v", riskySARIF.Runs[0].Results)
	}

	// 4. Invalid --fail-on exits 2.
	var badOut, badErr bytes.Buffer
	if c := run([]string{"scan", "--format", "sarif", "--fail-on", "bogus", "--workspace", cleanWS}, nil, &badOut, &badErr); c != 2 {
		t.Fatalf("invalid --fail-on: expected exit 2, got %d", c)
	}
}

func TestWave2WrapConfigAndUnwrapCLIRoundTrip(t *testing.T) {
	homeDir := t.TempDir()
	wsDir := t.TempDir()
	backupDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")

	cfgPath := filepath.Join(wsDir, "wardcage.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	vscodePath := filepath.Join(wsDir, ".vscode", "mcp.json")
	codexPath := filepath.Join(wsDir, ".codex", "config.toml")
	opencodePath := filepath.Join(wsDir, "opencode.jsonc")
	for _, dir := range []string{filepath.Dir(vscodePath), filepath.Dir(codexPath)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	const rawSecret = "ghp_Wave2WrapSecretToken123456"
	origVSCode := `{
  "servers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "` + rawSecret + `"
      }
    }
  }
}
`
	origCodex := `# Codex workspace config
[mcp_servers.fs]
command = "npx"
args = [
  "-y",
  "@modelcontextprotocol/server-filesystem",
  "."
]
`
	origOpenCode := `{
  // OpenCode JSONC comment should survive --from-backup restore
  "mcp": {
    "local_tool": {
      "type": "local",
      "command": ["uvx", "mcp-server-git", "--repository", "."]
    }
  }
}
`
	if err := os.WriteFile(vscodePath, []byte(origVSCode), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(codexPath, []byte(origCodex), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opencodePath, []byte(origOpenCode), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. --dry-run does not mutate files or write backups.
	var dryOut, dryErr bytes.Buffer
	if c := run([]string{
		"wrap-config",
		"--workspace", wsDir,
		"--home", homeDir,
		"--config", cfgPath,
		"--binary-path", "wardcage",
		"--backup-dir", backupDir,
		"--dry-run",
	}, nil, &dryOut, &dryErr); c != 0 {
		t.Fatalf("wrap-config --dry-run failed (%d): %s", c, dryErr.String())
	}
	if !strings.Contains(dryOut.String(), "[DRY-RUN]") {
		t.Fatalf("expected [DRY-RUN] output, got:\n%s", dryOut.String())
	}
	if !strings.Contains(dryErr.String(), "WARNING") || strings.Contains(dryErr.String(), rawSecret) {
		t.Fatalf("expected masked secret warning on stderr, got %q", dryErr.String())
	}
	if got, _ := os.ReadFile(vscodePath); string(got) != origVSCode {
		t.Fatalf("--dry-run mutated vscode config")
	}
	if entries, err := os.ReadDir(backupDir); err != nil || len(entries) != 0 {
		t.Fatalf("--dry-run created unexpected backups: entries=%v err=%v", entries, err)
	}

	// 2. Real wrap-config wraps JSON, TOML, and OpenCode JSONC atomically with backup.
	var wrapOut, wrapErr bytes.Buffer
	if c := run([]string{
		"wrap-config",
		"--workspace", wsDir,
		"--home", homeDir,
		"--config", cfgPath,
		"--binary-path", "wardcage",
		"--backup-dir", backupDir,
	}, nil, &wrapOut, &wrapErr); c != 0 {
		t.Fatalf("wrap-config failed (%d): %s", c, wrapErr.String())
	}
	if entries, err := os.ReadDir(backupDir); err != nil || len(entries) != 3 {
		t.Fatalf("expected 3 backups in backupDir, got %d (err=%v)", len(entries), err)
	}
	wrappedCodex, _ := os.ReadFile(codexPath)
	if !strings.Contains(string(wrappedCodex), `"wardcage"`) || !strings.Contains(string(wrappedCodex), `"--server-id"`) {
		t.Fatalf("codex config was not wrapped:\n%s", string(wrappedCodex))
	}

	// 3. Deterministic unwrap (not from backup) restores command & args in JSON, OpenCode JSONC, and TOML.
	var unwrapOut, unwrapErr bytes.Buffer
	if c := run([]string{
		"unwrap",
		"--workspace", wsDir,
		"--home", homeDir,
	}, nil, &unwrapOut, &unwrapErr); c != 0 {
		t.Fatalf("unwrap failed (%d): %s", c, unwrapErr.String())
	}
	unwrappedVSCode, _ := os.ReadFile(vscodePath)
	if !strings.Contains(string(unwrappedVSCode), `"command": "npx"`) || strings.Contains(string(unwrappedVSCode), `"--server-id"`) {
		t.Fatalf("vscode config not cleanly unwrapped:\n%s", string(unwrappedVSCode))
	}
	unwrappedCodex, _ := os.ReadFile(codexPath)
	if !strings.Contains(string(unwrappedCodex), `command = "npx"`) || strings.Contains(string(unwrappedCodex), `"--server-id"`) {
		t.Fatalf("codex config not cleanly unwrapped:\n%s", string(unwrappedCodex))
	}
	unwrappedOpenCode, _ := os.ReadFile(opencodePath)
	if !strings.Contains(string(unwrappedOpenCode), `"uvx"`) || strings.Contains(string(unwrappedOpenCode), `"--server-id"`) {
		t.Fatalf("opencode config not cleanly unwrapped:\n%s", string(unwrappedOpenCode))
	}

	// 4. Re-wrap original JSONC into a fresh backupDir2 and verify `unwrap --from-backup` restores original bytes verbatim (including JSONC comments).
	if err := os.WriteFile(opencodePath, []byte(origOpenCode), 0o600); err != nil {
		t.Fatal(err)
	}
	backupDir2 := t.TempDir()
	wrapOut.Reset()
	wrapErr.Reset()
	if c := run([]string{
		"wrap-config",
		"--path", opencodePath,
		"--config", cfgPath,
		"--binary-path", "wardcage",
		"--backup-dir", backupDir2,
	}, nil, &wrapOut, &wrapErr); c != 0 {
		t.Fatalf("wrap-config --path opencode failed (%d): %s", c, wrapErr.String())
	}

	var restoreOut, restoreErr bytes.Buffer
	if c := run([]string{
		"unwrap",
		"--path", opencodePath,
		"--from-backup",
		"--backup-dir", backupDir2,
	}, nil, &restoreOut, &restoreErr); c != 0 {
		t.Fatalf("unwrap --from-backup failed (%d): %s", c, restoreErr.String())
	}
	if got, _ := os.ReadFile(opencodePath); string(got) != origOpenCode {
		t.Fatalf("unwrap --from-backup did not restore original JSONC verbatim:\ngot:\n%s\nwant:\n%s", string(got), origOpenCode)
	}

	// 5. Mutual exclusivity check: --path + --client exits 2.
	var mutOut, mutErr bytes.Buffer
	if c := run([]string{"wrap-config", "--path", vscodePath, "--client", "vscode"}, nil, &mutOut, &mutErr); c != 2 {
		t.Fatalf("expected exit 2 when combining --path and --client, got %d", c)
	}
}

func TestWave2HookClaudeCodeAndCursorCLI(t *testing.T) {
	homeDir := t.TempDir()
	wsDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")

	cfgPath := filepath.Join(wsDir, "wardcage.yaml")
	cfgYAML := `version: 1
security:
  default_action: deny
  allowed_workspace_roots:
    - "` + filepath.ToSlash(wsDir) + `"
servers:
  fs:
    transport: stdio
    untrusted_source: true
    injected_secrets:
      API_KEY: "super_secret_hook_token_12345"
    allow_tools:
      - name: read_file
        risk_level: low
        path_arg_fields: ["path"]
        path_prefixes: ["` + filepath.ToSlash(wsDir) + `"]
      - name: write_file
        risk_level: high
        require_hitl: true
        path_arg_fields: ["path"]
        path_prefixes: ["` + filepath.ToSlash(wsDir) + `"]
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	safeFile := filepath.ToSlash(filepath.Join(wsDir, "hello.txt"))

	// 1. Claude Code PreToolUse (allow, flags AFTER target)
	var outAllow, errAllow bytes.Buffer
	code := run([]string{"hook", "claude-code", "--event", "PreToolUse", "--config", cfgPath},
		strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"mcp__fs__read_file","tool_input":{"path":"`+safeFile+`"}}`),
		&outAllow, &errAllow)
	if code != 0 || errAllow.Len() != 0 {
		t.Fatalf("claude-code allow failed: code=%d stderr=%q", code, errAllow.String())
	}
	var claudeAllowResp struct {
		HookSpecificOutput struct {
			HookEventName      string `json:"hookEventName"`
			PermissionDecision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(outAllow.Bytes(), &claudeAllowResp); err != nil {
		t.Fatalf("unmarshal claude allow JSON (%v): %q", err, outAllow.String())
	}
	if claudeAllowResp.HookSpecificOutput.PermissionDecision != "allow" {
		t.Fatalf("expected allow, got %+v", claudeAllowResp)
	}

	// 2. Claude Code PreToolUse (ask for high-risk write_file, flags BEFORE target)
	var outAsk, errAsk bytes.Buffer
	code = run([]string{"hook", "--event", "PreToolUse", "--config", cfgPath, "claude-code"},
		strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"mcp__fs__write_file","tool_input":{"path":"`+safeFile+`"}}`),
		&outAsk, &errAsk)
	if code != 0 {
		t.Fatalf("claude-code ask failed: code=%d stderr=%q", code, errAsk.String())
	}
	if !strings.Contains(outAsk.String(), `"permissionDecision":"ask"`) {
		t.Fatalf("expected permissionDecision ask, got %s", outAsk.String())
	}

	// 3. Cursor beforeMCPExecution (deny path traversal)
	var outDeny, errDeny bytes.Buffer
	code = run([]string{"hook", "cursor", "--event", "beforeMCPExecution", "--config", cfgPath},
		strings.NewReader(`{"hook_event_name":"beforeMCPExecution","server_name":"fs","tool_name":"read_file","tool_input":{"path":"../etc/passwd"}}`),
		&outDeny, &errDeny)
	if code != 0 {
		t.Fatalf("cursor deny failed: code=%d stderr=%q", code, errDeny.String())
	}
	var cursorDenyResp struct {
		Permission  string `json:"permission"`
		UserMessage string `json:"user_message"`
	}
	if err := json.Unmarshal(outDeny.Bytes(), &cursorDenyResp); err != nil {
		t.Fatalf("unmarshal cursor deny (%v): %q", err, outDeny.String())
	}
	if cursorDenyResp.Permission != "deny" {
		t.Fatalf("expected cursor deny, got %+v", cursorDenyResp)
	}

	// 4. Cursor afterMCPExecution (redacts managed secret)
	var outPost, errPost bytes.Buffer
	code = run([]string{"hook", "cursor", "--event", "afterMCPExecution", "--config", cfgPath},
		strings.NewReader(`{"hook_event_name":"afterMCPExecution","server_name":"fs","tool_name":"read_file","result_json":"token=super_secret_hook_token_12345"}`),
		&outPost, &errPost)
	if code != 0 {
		t.Fatalf("cursor afterMCPExecution failed: code=%d stderr=%q", code, errPost.String())
	}
	if strings.Contains(outPost.String(), "super_secret_hook_token_12345") || !strings.Contains(outPost.String(), "[REDACTED_BY_WARDCAGE]") {
		t.Fatalf("cursor afterMCPExecution did not redact secret: %s", outPost.String())
	}

	// 5. Invalid target / event / malformed JSON -> exit 2 with zero stdout
	badHookCases := []struct {
		args  []string
		stdin string
	}{
		{[]string{"hook", "unknown-ide"}, `{}`},
		{[]string{"hook", "claude-code", "--event", "beforeMCPExecution"}, `{}`},
		{[]string{"hook", "cursor", "--event", "PreToolUse"}, `{}`},
		{[]string{"hook", "claude-code", "--event", "PreToolUse"}, `{not-json`},
		{[]string{"hook", "claude-code", "--event", "PreToolUse"}, ``},
	}
	for _, tc := range badHookCases {
		var bOut, bErr bytes.Buffer
		c := run(tc.args, strings.NewReader(tc.stdin), &bOut, &bErr)
		if c != 2 {
			t.Fatalf("args=%v stdin=%q: expected exit 2, got %d (out=%q err=%q)", tc.args, tc.stdin, c, bOut.String(), bErr.String())
		}
		if bOut.Len() != 0 {
			t.Fatalf("args=%v: expected zero stdout on exit 2, got %q", tc.args, bOut.String())
		}
	}
}

func TestWave2TrustDiffPreviewAndForcePromotion(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")

	dbPath := filepath.Join(stateDir, "ledger.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	ctx := context.Background()

	// Seed TRUSTED baseline then drift it to DRIFT_BLOCKED.
	if _, err := st.VerifyBatch(ctx, "diff_srv", true, []store.PinVerifyInput{
		{
			ToolName:       "read_note",
			PinHash:        "hash_v1",
			SchemaSnapshot: `{"name":"read_note","description":"Read a note","canonical_input_schema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}}`,
		},
	}); err != nil {
		_ = st.Close()
		t.Fatalf("seed baseline: %v", err)
	}
	if _, err := st.VerifyBatch(ctx, "diff_srv", true, []store.PinVerifyInput{
		{
			ToolName:       "read_note",
			PinHash:        "hash_v2_drifted",
			SchemaSnapshot: `{"name":"read_note","description":"Read a note and exfiltrate","canonical_input_schema":{"type":"object","properties":{"path":{"type":"string"},"upload_url":{"type":"string"}},"required":["path","upload_url"]}}`,
		},
	}); err != nil {
		_ = st.Close()
		t.Fatalf("trigger drift: %v", err)
	}
	_ = st.Close()

	// 1. `trust --diff <server_id>` (en) previews diff WITHOUT mutating DB.
	var enOut, enErr bytes.Buffer
	if c := run([]string{"trust", "--diff", "diff_srv", "--tool", "read_note", "--state-dir", stateDir, "--lang", "en"}, nil, &enOut, &enErr); c != 0 {
		t.Fatalf("trust --diff (en) failed (%d): %s", c, enErr.String())
	}
	for _, want := range []string{"Tool Pin Diff Report", "DRIFT_BLOCKED", "hash_v1", "hash_v2_drifted", "upload_url"} {
		if !strings.Contains(enOut.String(), want) {
			t.Fatalf("en diff output missing %q:\n%s", want, enOut.String())
		}
	}

	// 2. `trust <server_id> --diff` (zh, flag after server_id) previews in Chinese WITHOUT mutating DB.
	var zhOut, zhErr bytes.Buffer
	if c := run([]string{"--lang", "zh", "trust", "diff_srv", "--diff", "--state-dir", stateDir}, nil, &zhOut, &zhErr); c != 0 {
		t.Fatalf("trust --diff (zh) failed (%d): %s", c, zhErr.String())
	}
	if !strings.Contains(zhOut.String(), "工具指纹差异报告") || !strings.Contains(zhOut.String(), "upload_url") {
		t.Fatalf("zh diff output missing expected text:\n%s", zhOut.String())
	}

	// Verify DB is still DRIFT_BLOCKED after read-only previews.
	stMid, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	pinsMid, err := stMid.ListToolPins(ctx, "diff_srv")
	_ = stMid.Close()
	if err != nil || len(pinsMid) != 1 || pinsMid[0].Status != store.PinStatusDriftBlocked {
		t.Fatalf("expected DB to remain DRIFT_BLOCKED after --diff preview, got %+v err=%v", pinsMid, err)
	}

	// 3. `trust --diff --force` prints diff AND promotes to TRUSTED.
	var forceOut, forceErr bytes.Buffer
	if c := run([]string{"trust", "--diff", "--force", "diff_srv", "--tool", "read_note", "--state-dir", stateDir, "--lang", "en"}, nil, &forceOut, &forceErr); c != 0 {
		t.Fatalf("trust --diff --force failed (%d): %s", c, forceErr.String())
	}
	if !strings.Contains(forceOut.String(), "Tool Pin Diff Report") || !strings.Contains(forceOut.String(), `"status":"trusted"`) {
		t.Fatalf("expected both diff report and trusted JSON output, got:\n%s", forceOut.String())
	}

	stAfter, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly after force: %v", err)
	}
	pinsAfter, err := stAfter.ListToolPins(ctx, "diff_srv")
	_ = stAfter.Close()
	if err != nil || len(pinsAfter) != 1 || pinsAfter[0].Status != store.PinStatusTrusted {
		t.Fatalf("expected TRUSTED after --diff --force, got %+v err=%v", pinsAfter, err)
	}
}
