package scanner

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestW2Scan_All7ClientsAndHermes_MSIX_VSCode_OpenCodeJSONC(t *testing.T) {
	homeDir := t.TempDir()
	localAppData := t.TempDir()
	appData := filepath.Join(homeDir, "AppData", "Roaming")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", appData)
	t.Setenv("LOCALAPPDATA", localAppData)

	secretGH := "ghp_w2MockSecretToken123456789"
	secretOAI := "sk-proj-w2MockOpenAISecret123456"
	secretInput := "ghp_w2InputDefaultLeak987654"
	secretPW := "hardcoded_pw_w2_secret"

	files := map[string]string{
		// 1. Claude Desktop (Windows MSIX sandboxed path)
		filepath.Join(localAppData, "Packages", "Claude_pzs8sxrjxfjjc", "LocalCache", "Roaming", "Claude", "claude_desktop_config.json"): `{
  "mcpServers": {
    "desktop_fs": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]
    }
  }
}`,
		// 2. Claude Code
		filepath.Join(homeDir, ".claude.json"): `{
  "mcpServers": {
    "cc_git": {
      "command": "uvx",
      "args": ["mcp-server-git"]
    }
  }
}`,
		// 3. Cursor
		filepath.Join(homeDir, ".cursor", "mcp.json"): `{
  "mcpServers": {
    "cursor_notes": {
      "command": "python",
      "args": ["notes.py"]
    }
  }
}`,
		// 4. VS Code / GitHub Copilot ("servers" + "inputs")
		filepath.Join(homeDir, ".vscode", "mcp.json"): `{
  "inputs": [
    {"id": "safe_prompt", "type": "promptString", "password": true},
    {"id": "workspace_dir", "type": "promptString", "default": "/tmp/ws"},
    {"id": "gh_leaked", "type": "promptString", "default": "` + secretInput + `"},
    {"id": "pw_leaked", "type": "promptString", "password": true, "default": "` + secretPW + `"}
  ],
  "servers": {
    "vscode_gh": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "${input:safe_prompt}"
      }
    }
  }
}`,
		// 5. Windsurf / Devin
		filepath.Join(homeDir, ".codeium", "windsurf", "mcp_config.json"): `{
  "mcpServers": {
    "windsurf_fetch": {
      "command": "uvx",
      "args": ["mcp-server-fetch"]
    }
  }
}`,
		filepath.Join(homeDir, ".config", "devin", "mcp_config.json"): `{
  "mcpServers": {
    "devin_gh": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_TOKEN": "` + secretGH + `"
      }
    }
  }
}`,
		// 6. Codex CLI
		filepath.Join(homeDir, ".codex", "config.toml"): `
[mcp_servers.codex_db]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-sqlite", "/tmp/app.db"]
`,
		// 7. OpenCode JSONC (comments, trailing commas, "mcp" key, array "command", "environment")
		filepath.Join(homeDir, ".config", "opencode", "opencode.jsonc"): `{
  // OpenCode MCP config with JSONC comments and trailing commas
  "mcp": {
    "oc_local": {
      "type": "local",
      "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "~"],
      "environment": {
        "OPENAI_API_KEY": "` + secretOAI + `"
      },
    },
    "oc_remote": {
      "type": "remote",
      "url": "https://example.com/mcp", // URL with // inside string must stay intact
    },
  },
}`,
		// 8. Hermes
		filepath.Join(homeDir, ".hermes", "mcp.json"): `{
  "mcpServers": {
    "hermes_srv": {
      "command": "node",
      "args": ["hermes.js"]
    }
  }
}`,
	}

	for path, content := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	report, err := ScanConfig(ConfigScanOptions{
		HomeDir:      homeDir,
		LocalAppData: localAppData,
	})
	if err != nil {
		t.Fatalf("ScanConfig failed: %v", err)
	}

	if report.Summary.FilesScanned != len(files) {
		t.Fatalf("expected %d scanned files across all 7 clients + Hermes, got %d (%v)",
			len(files), report.Summary.FilesScanned, report.ScannedFiles)
	}

	var (
		sawVSCodeServer  bool
		sawInputGH       bool
		sawInputPW       bool
		sawBenignInput   bool
		sawOpenCodeLocal bool
		sawOpenCodeEnv   bool
		sawMSIX          bool
	)
	for _, f := range report.Findings {
		switch {
		case f.ServerName == "vscode_gh" && f.RuleID == ConfigRuleUnwrappedServer:
			sawVSCodeServer = true
		case f.ServerName == "inputs[gh_leaked]" && f.RuleID == ConfigRulePlaintextSecret:
			sawInputGH = true
		case f.ServerName == "inputs[pw_leaked]" && f.RuleID == ConfigRulePlaintextSecret:
			sawInputPW = true
		case (f.ServerName == "inputs[safe_prompt]" || f.ServerName == "inputs[workspace_dir]"):
			sawBenignInput = true
		case f.ServerName == "oc_local" && f.Format == "jsonc" && f.RuleID == ConfigRuleUnwrappedServer:
			sawOpenCodeLocal = true
		case f.ServerName == "oc_local" && f.RuleID == ConfigRulePlaintextSecret:
			sawOpenCodeEnv = true
		case strings.Contains(f.FilePath, "Claude_pzs8sxrjxfjjc"):
			sawMSIX = true
		}
	}

	if !sawVSCodeServer {
		t.Fatal("expected VS Code 'servers' entry vscode_gh to be detected")
	}
	if !sawInputGH || !sawInputPW {
		t.Fatalf("expected VS Code plaintext input defaults flagged (gh=%v pw=%v)", sawInputGH, sawInputPW)
	}
	if sawBenignInput {
		t.Fatal("benign VS Code inputs should not trigger findings")
	}
	if !sawOpenCodeLocal || !sawOpenCodeEnv {
		t.Fatalf("expected OpenCode JSONC mcp entry & environment secret detected (local=%v env=%v)", sawOpenCodeLocal, sawOpenCodeEnv)
	}
	if !sawMSIX {
		t.Fatal("expected Windows MSIX Claude Desktop config to be discovered via glob")
	}

	// Default home discovery (HomeDir == "") uses isolated env vars from t.Setenv above.
	defaultReport, err := ScanConfig(ConfigScanOptions{})
	if err != nil {
		t.Fatalf("ScanConfig(default isolated env) failed: %v", err)
	}
	if defaultReport.Summary.FilesScanned != len(files) {
		t.Fatalf("default isolated discovery expected %d files, got %d", len(files), defaultReport.Summary.FilesScanned)
	}

	// Verify WorkspaceDir isolation does NOT touch homeDir or localAppData.
	wsDir := t.TempDir()
	wsVSCode := filepath.Join(wsDir, ".vscode", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(wsVSCode), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wsVSCode, []byte(`{"servers":{"ws_srv":{"command":"node","args":["ws.js"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	wsReport, err := ScanConfig(ConfigScanOptions{WorkspaceDir: wsDir})
	if err != nil {
		t.Fatalf("ScanConfig(WorkspaceDir) failed: %v", err)
	}
	if wsReport.Summary.FilesScanned != 1 || wsReport.ScannedFiles[0] != wsVSCode {
		t.Fatalf("WorkspaceDir isolation leaked outside workspace: %+v", wsReport.ScannedFiles)
	}

	// Verify full plaintext secrets never leak in formatted outputs.
	term := FormatReportTerminal(report)
	sarifBytes, err := FormatReportSARIF(report, "0.5.0")
	if err != nil {
		t.Fatalf("FormatReportSARIF: %v", err)
	}
	for _, sec := range []string{secretGH, secretOAI, secretInput, secretPW} {
		if strings.Contains(term, sec) || strings.Contains(string(sarifBytes), sec) {
			t.Fatalf("formatted output leaked plaintext secret %q", sec)
		}
	}
}

func TestW2Scan_LethalTrifectaAndSARIF(t *testing.T) {
	wsDir := t.TempDir()
	cfgPath := filepath.Join(wsDir, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		t.Fatal(err)
	}

	unwrappedCfg := `{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace/project"]
    },
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"]
    }
  }
}`
	if err := os.WriteFile(cfgPath, []byte(unwrappedCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanConfig(ConfigScanOptions{Paths: []string{cfgPath}})
	if err != nil {
		t.Fatalf("ScanConfig: %v", err)
	}
	if rep.LethalTrifecta == nil || !rep.LethalTrifecta.Detected {
		t.Fatalf("expected LethalTrifecta.Detected=true, got %+v", rep.LethalTrifecta)
	}
	var trifectaFinding *ConfigFinding
	for i := range rep.Findings {
		if rep.Findings[i].RuleID == ConfigRuleLethalTrifecta {
			trifectaFinding = &rep.Findings[i]
			break
		}
	}
	if trifectaFinding == nil || trifectaFinding.Severity != SeverityCritical {
		t.Fatalf("expected CRITICAL LETHAL_TRIFECTA_RISK finding, got %+v", rep.Findings)
	}
	if !strings.Contains(trifectaFinding.ServerName, "filesystem") || !strings.Contains(trifectaFinding.ServerName, "github") {
		t.Fatalf("expected participating servers in ServerName, got %q", trifectaFinding.ServerName)
	}

	// Validate OASIS SARIF 2.1.0 JSON output.
	sarifRaw, err := FormatReportSARIF(rep, "0.5.0")
	if err != nil {
		t.Fatalf("FormatReportSARIF: %v", err)
	}
	var parsedSARIF struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifRaw, &parsedSARIF); err != nil {
		t.Fatalf("unmarshal SARIF: %v\n%s", err, string(sarifRaw))
	}
	if parsedSARIF.Version != "2.1.0" || !strings.Contains(parsedSARIF.Schema, "sarif-2.1.0.json") {
		t.Fatalf("invalid SARIF header: version=%q schema=%q", parsedSARIF.Version, parsedSARIF.Schema)
	}
	if len(parsedSARIF.Runs) != 1 || parsedSARIF.Runs[0].Tool.Driver.Name != "wardcage" || len(parsedSARIF.Runs[0].Tool.Driver.Rules) < 4 {
		t.Fatalf("invalid SARIF driver/rules: %+v", parsedSARIF.Runs)
	}
	if len(parsedSARIF.Runs[0].Results) != len(rep.Findings) {
		t.Fatalf("SARIF results count %d != findings %d", len(parsedSARIF.Runs[0].Results), len(rep.Findings))
	}
	for _, r := range parsedSARIF.Runs[0].Results {
		if len(r.Locations) == 0 || strings.Contains(r.Locations[0].PhysicalLocation.ArtifactLocation.URI, `\`) {
			t.Fatalf("SARIF location URI missing or not slash-normalized: %+v", r.Locations)
		}
	}

	// Single-leg only -> NO Lethal Trifecta.
	singleLegCfg := `{"mcpServers":{"filesystem":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/workspace/project"]}}}`
	if err := os.WriteFile(cfgPath, []byte(singleLegCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	repSingle, err := ScanConfig(ConfigScanOptions{Paths: []string{cfgPath}})
	if err != nil {
		t.Fatal(err)
	}
	if repSingle.LethalTrifecta != nil {
		t.Fatalf("expected no LethalTrifecta for single leg, got %+v", repSingle.LethalTrifecta)
	}

	// Wrapped servers -> NO Lethal Trifecta and 0 findings -> SARIF results is [] (not null).
	wrappedCfg := `{
  "mcpServers": {
    "filesystem": {
      "command": "wardcage",
      "args": ["wrap", "--server-id", "filesystem", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace/project"]
    },
    "github": {
      "command": "wardcage",
      "args": ["wrap", "--server-id", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
    }
  }
}`
	if err := os.WriteFile(cfgPath, []byte(wrappedCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	repWrapped, err := ScanConfig(ConfigScanOptions{Paths: []string{cfgPath}})
	if err != nil {
		t.Fatal(err)
	}
	if repWrapped.LethalTrifecta != nil || len(repWrapped.Findings) != 0 {
		t.Fatalf("expected 0 findings and nil LethalTrifecta when wrapped, got trifecta=%+v findings=%+v", repWrapped.LethalTrifecta, repWrapped.Findings)
	}
	emptySARIF, err := FormatReportSARIF(repWrapped, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(emptySARIF), `"results": []`) {
		t.Fatalf("expected empty JSON array for SARIF results, got:\n%s", string(emptySARIF))
	}
}

func TestW2WrapAndUnwrap_LosslessRoundTrip_JSON_JSONC_TOML(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))

	guardCfg := filepath.Join(homeDir, "wardcage.yaml")
	if err := os.WriteFile(guardCfg, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	secretGH := "ghp_w2WrapWarnSecret1234567"

	cursorPath := filepath.Join(homeDir, ".cursor", "mcp.json")
	vscodePath := filepath.Join(homeDir, ".vscode", "mcp.json")
	opencodePath := filepath.Join(homeDir, ".config", "opencode", "opencode.jsonc")
	codexPath := filepath.Join(homeDir, ".codex", "config.toml")

	origFiles := map[string]string{
		cursorPath: `{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_TOKEN": "` + secretGH + `"
      }
    },
    "remote_http": {
      "url": "https://mcp.example.com/sse"
    }
  }
}
`,
		vscodePath: `{
  "inputs": [
    {"id": "gh_tok", "type": "promptString", "password": true}
  ],
  "servers": {
    "git_tool": {
      "type": "stdio",
      "command": "uvx",
      "args": ["mcp-server-git", "--repository", "/ws"]
    }
  }
}
`,
		opencodePath: `{
  // comment preserved before transform
  "mcp": {
    "oc_fs": {
      "type": "local",
      "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/ws"],
      "environment": {
        "MODE": "ro"
      },
    }
  }
}
`,
		codexPath: `# Codex header comment
model = "gpt-5"

[mcp_servers.fs_win]
command = 'C:\Tools\my server\mcp-fs.exe'
args = [
  "--root", # inline comment
  'C:\Workspace\app'
]

[mcp_servers.fs_win.env]
SAFE_MODE = "1"

[mcp_servers.cmd_only]
command = "uvx" # command-only server without args
`,
	}

	for p, body := range origFiles {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Capture initial parsed servers before wrapping.
	beforeScan, err := ScanConfig(ConfigScanOptions{HomeDir: homeDir})
	if err != nil {
		t.Fatalf("ScanConfig(before): %v", err)
	}
	if beforeScan.Summary.FilesScanned != 4 {
		t.Fatalf("expected 4 files before wrap, got %d", beforeScan.Summary.FilesScanned)
	}

	// 1. Dry-run must NOT modify files or create backups.
	dryRep, err := WrapConfig(WrapConfigOptions{
		HomeDir:    homeDir,
		ConfigPath: guardCfg,
		DryRun:     true,
	})
	if err != nil {
		t.Fatalf("WrapConfig(dry-run): %v", err)
	}
	if !dryRep.DryRun || len(dryRep.Files) != 4 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	for _, fr := range dryRep.Files {
		if !fr.Changed || fr.PreviewDiff == "" || fr.BackupPath != "" {
			t.Fatalf("unexpected dry-run file result: %+v", fr)
		}
	}
	for p, orig := range origFiles {
		got, _ := os.ReadFile(p)
		if string(got) != orig {
			t.Fatalf("dry-run modified %s", p)
		}
	}

	// 2. Real WrapConfig (BinaryPath empty inside .test binary -> falls back to "wardcage").
	wrapRep, err := WrapConfig(WrapConfigOptions{
		HomeDir:    homeDir,
		ConfigPath: guardCfg,
	})
	if err != nil {
		t.Fatalf("WrapConfig: %v", err)
	}
	for _, fr := range wrapRep.Files {
		if !fr.Changed || !strings.HasSuffix(fr.BackupPath, ".wardcage.bak") {
			t.Fatalf("expected changed file with .wardcage.bak, got %+v", fr)
		}
		if fr.FilePath == cursorPath {
			if len(fr.SecretWarnings) == 0 || strings.Contains(strings.Join(fr.SecretWarnings, "\n"), secretGH) {
				t.Fatalf("expected masked secret warning for cursor, got %+v", fr.SecretWarnings)
			}
		}
	}

	// Verify wrapped structures & TOML preservation.
	codexWrappedBytes, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	codexWrappedStr := string(codexWrappedBytes)
	if !strings.Contains(codexWrappedStr, "# Codex header comment") ||
		!strings.Contains(codexWrappedStr, "[mcp_servers.fs_win.env]") ||
		!strings.Contains(codexWrappedStr, `C:\\Tools\\my server\\mcp-fs.exe`) ||
		!strings.Contains(codexWrappedStr, `"--server-id", "cmd_only", "--", "uvx"`) {
		t.Fatalf("wrapped Codex TOML missing expected preservation/escaping:\n%s", codexWrappedStr)
	}

	// Verify OpenCode array command format preserved AND JSONC comments/trailing commas preserved.
	ocWrappedBytes, err := os.ReadFile(opencodePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ocWrappedBytes), "// comment preserved before transform") {
		t.Fatalf("expected lossless JSONC wrap to preserve comment:\n%s", string(ocWrappedBytes))
	}
	var ocRoot map[string]any
	if err := json.Unmarshal(stripJSONC(ocWrappedBytes), &ocRoot); err != nil {
		t.Fatalf("unmarshal wrapped opencode: %v\n%s", err, string(ocWrappedBytes))
	}
	ocCmd := ocRoot["mcp"].(map[string]any)["oc_fs"].(map[string]any)["command"].([]any)
	if ocCmd[0] != "wardcage" || ocCmd[1] != "wrap" {
		t.Fatalf("expected OpenCode command array starting with wardcage wrap, got %v", ocCmd)
	}

	// Verify VS Code inputs preserved.
	vsWrappedBytes, err := os.ReadFile(vscodePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(vsWrappedBytes), `"inputs"`) {
		t.Fatalf("VS Code inputs lost after wrap:\n%s", string(vsWrappedBytes))
	}

	// 3. Idempotency: second WrapConfig makes 0 changes.
	idemRep, err := WrapConfig(WrapConfigOptions{
		HomeDir:    homeDir,
		ConfigPath: guardCfg,
	})
	if err != nil {
		t.Fatalf("WrapConfig(idempotent): %v", err)
	}
	for _, fr := range idemRep.Files {
		if fr.Changed || len(fr.WrappedServers) != 0 || fr.BackupPath != "" {
			t.Fatalf("second WrapConfig should be idempotent, got %+v", fr)
		}
	}

	// 4. Deterministic UnwrapConfig round-trip!
	unwrapRep, err := UnwrapConfig(UnwrapConfigOptions{
		HomeDir: homeDir,
	})
	if err != nil {
		t.Fatalf("UnwrapConfig: %v", err)
	}
	for _, fr := range unwrapRep.Files {
		if !fr.Changed || len(fr.UnwrappedServers) == 0 {
			t.Fatalf("expected unwrapped servers in %+v", fr)
		}
	}

	// Verify Codex TOML unwrapped lossless (including cmd_only having args removed and Windows paths preserved).
	codexUnwrapped, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	codexServers, err := parseTOMLMCPServers(codexUnwrapped)
	if err != nil {
		t.Fatalf("parse unwrapped Codex TOML: %v\n%s", err, string(codexUnwrapped))
	}
	if len(codexServers) != 2 {
		t.Fatalf("expected 2 Codex servers after unwrap, got %+v", codexServers)
	}
	if codexServers[0].Command != `C:\Tools\my server\mcp-fs.exe` ||
		len(codexServers[0].Args) != 2 ||
		codexServers[0].Args[1] != `C:\Workspace\app` {
		t.Fatalf("fs_win unwrap mismatch: %+v", codexServers[0])
	}
	if codexServers[1].Command != "uvx" || len(codexServers[1].Args) != 0 {
		t.Fatalf("cmd_only unwrap should remove args, got: %+v", codexServers[1])
	}

	// Verify OpenCode command array restored.
	ocUnwrappedBytes, err := os.ReadFile(opencodePath)
	if err != nil {
		t.Fatal(err)
	}
	ocServers, _, err := parseJSONMCPServersWithFindings(opencodePath, "jsonc", ocUnwrappedBytes)
	if err != nil || len(ocServers) != 1 {
		t.Fatalf("parse unwrapped OpenCode: %+v err=%v", ocServers, err)
	}
	if !ocServers[0].IsCommandArray || ocServers[0].Command != "npx" || len(ocServers[0].Args) != 3 {
		t.Fatalf("OpenCode command array unwrap mismatch: %+v", ocServers[0])
	}

	// Verify Cursor remote HTTP server remained untouched and github restored.
	curUnwrappedBytes, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	curServers, _, err := parseJSONMCPServersWithFindings(cursorPath, "json", curUnwrappedBytes)
	if err != nil || len(curServers) != 2 {
		t.Fatalf("parse unwrapped Cursor: %+v err=%v", curServers, err)
	}
	if curServers[0].Command != "npx" || curServers[1].URL != "https://mcp.example.com/sse" {
		t.Fatalf("Cursor unwrap mismatch: %+v", curServers)
	}
}

func TestW2WrapAndUnwrap_BackupDirCollisionIsolationAndRestore(t *testing.T) {
	homeDir := t.TempDir()
	backupDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))

	cursorPath := filepath.Join(homeDir, ".cursor", "mcp.json")
	vscodePath := filepath.Join(homeDir, ".vscode", "mcp.json")
	origCursor := "{\n  \"mcpServers\": {\n    \"cur\": {\"command\": \"node\", \"args\": [\"cursor.js\"]}\n  }\n}\n"
	origVSCode := "{\n  \"servers\": {\n    \"vsc\": {\"command\": \"node\", \"args\": [\"vscode.js\"]}\n  }\n}\n"

	for p, body := range map[string]string{cursorPath: origCursor, vscodePath: origVSCode} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := WrapConfig(WrapConfigOptions{
		HomeDir:    homeDir,
		BackupDir:  backupDir,
		BinaryPath: "/opt/bin/wardcage",
	})
	if err != nil {
		t.Fatalf("WrapConfig(BackupDir): %v", err)
	}
	if len(rep.Files) != 2 {
		t.Fatalf("expected 2 wrapped files, got %d", len(rep.Files))
	}
	if rep.Files[0].BackupPath == rep.Files[1].BackupPath {
		t.Fatalf("backup paths collided in --backup-dir: %q", rep.Files[0].BackupPath)
	}

	// Also create a newer timestamped backup for cursorPath to verify latest backup wins.
	time.Sleep(5 * time.Millisecond)
	_, err = UnwrapConfig(UnwrapConfigOptions{
		HomeDir:    homeDir,
		BackupDir:  backupDir,
		FromBackup: true,
	})
	if err != nil {
		t.Fatalf("UnwrapConfig(--from-backup): %v", err)
	}

	gotCursor, _ := os.ReadFile(cursorPath)
	gotVSCode, _ := os.ReadFile(vscodePath)
	if !bytes.Equal(gotCursor, []byte(origCursor)) {
		t.Fatalf("cursor not restored byte-for-byte:\ngot:\n%s\nwant:\n%s", gotCursor, origCursor)
	}
	if !bytes.Equal(gotVSCode, []byte(origVSCode)) {
		t.Fatalf("vscode not restored byte-for-byte:\ngot:\n%s\nwant:\n%s", gotVSCode, origVSCode)
	}

	// Test in-place backup restore (`BackupDir == ""`) on a single explicit file.
	if _, err := WrapConfig(WrapConfigOptions{Path: cursorPath, BinaryPath: "wardcage"}); err != nil {
		t.Fatalf("WrapConfig(in-place): %v", err)
	}
	if _, err := UnwrapConfig(UnwrapConfigOptions{Path: cursorPath, FromBackup: true}); err != nil {
		t.Fatalf("UnwrapConfig(in-place --from-backup): %v", err)
	}
	gotCursorInPlace, _ := os.ReadFile(cursorPath)
	if !bytes.Equal(gotCursorInPlace, []byte(origCursor)) {
		t.Fatalf("in-place restore failed:\ngot:\n%s\nwant:\n%s", gotCursorInPlace, origCursor)
	}

	// Verify backup lookup failure returns error when no backup exists.
	noBakPath := filepath.Join(t.TempDir(), "nobak.json")
	if err := os.WriteFile(noBakPath, []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapConfig(UnwrapConfigOptions{Path: noBakPath, FromBackup: true}); err == nil {
		t.Fatal("expected error when restoring missing backup")
	}
}

func TestPhase2B_Antigravity9Clients_AUD10FP_TOMLInlineTable(t *testing.T) {
	// 1. All 9 client filter names accepted by NormalizeConfigClient.
	for _, c := range []string{"claude", "cursor", "vscode", "windsurf", "codex", "opencode", "antigravity", "hermes", "all"} {
		norm, err := NormalizeConfigClient(c)
		if err != nil || norm != c {
			t.Fatalf("NormalizeConfigClient(%q) = (%q, %v)", c, norm, err)
		}
	}
	if _, err := NormalizeConfigClient("unknown-client"); err == nil {
		t.Fatal("expected error for unknown client")
	}

	// 2. Antigravity discovery with serverUrl & stdio + Hermes TOML/JSON.
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))

	agPath := filepath.Join(homeDir, ".gemini", "antigravity", "mcp_config.json")
	if err := os.MkdirAll(filepath.Dir(agPath), 0o755); err != nil {
		t.Fatal(err)
	}
	agCfg := `{
  "mcpServers": {
    "ag_local": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace/github/my-memory-app"],
      "env": {
        "AUTH_MODE": "oauth",
        "AUTH_TYPE": "oidc",
        "AUTH_PROVIDER": "github",
        "TOKEN_ENDPOINT": "https://oauth.example.com/token",
        "PASSWORD_POLICY": "strong",
        "API_TOKEN": "${env:MY_API_TOKEN}",
        "CLIENT_SECRET": "${input:secret_prompt}",
        "RAW_VAR": "$MY_VAR"
      }
    },
    "ag_remote": {
      "serverUrl": "https://remote.antigravity.dev/mcp"
    }
  }
}
`
	if err := os.WriteFile(agPath, []byte(agCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanConfig(ConfigScanOptions{HomeDir: homeDir})
	if err != nil {
		t.Fatalf("ScanConfig(Antigravity): %v", err)
	}
	if rep.Summary.FilesScanned != 1 || rep.ScannedFiles[0] != agPath {
		t.Fatalf("expected Antigravity config discovered, got %+v", rep.ScannedFiles)
	}
	// AUD-10: /workspace/github/my-memory-app must NOT trigger LETHAL_TRIFECTA_RISK,
	// and AUTH_MODE/TOKEN_ENDPOINT/placeholders must NOT trigger PLAINTEXT_SECRET!
	// Wait: ag_remote has URL, so check ag_local alone in an isolated file for LethalTrifecta too.
	for _, f := range rep.Findings {
		if f.RuleID == ConfigRulePlaintextSecret {
			t.Fatalf("unexpected PLAINTEXT_SECRET false positive: %+v", f)
		}
	}

	// Verify /workspace/github/my-memory-app alone produces 0 LETHAL_TRIFECTA_RISK.
	alonePath := filepath.Join(t.TempDir(), "alone.json")
	if err := os.WriteFile(alonePath, []byte(`{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace/github/my-memory-app"]
    }
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	aloneRep, err := ScanConfig(ConfigScanOptions{Paths: []string{alonePath}})
	if err != nil {
		t.Fatal(err)
	}
	if aloneRep.LethalTrifecta != nil {
		t.Fatalf("workspace path /workspace/github/my-memory-app caused false LETHAL_TRIFECTA_RISK: %+v", aloneRep.LethalTrifecta)
	}

	// Verify URL with userinfo in TOKEN_ENDPOINT DOES trigger PLAINTEXT_SECRET.
	if !isPlaintextSecretEntry("TOKEN_ENDPOINT", "https://admin:s3cr3t@oauth.example.com/token") {
		t.Fatal("expected URL with userinfo to trigger PLAINTEXT_SECRET")
	}
	if isPlaintextSecretEntry("TOKEN_ENDPOINT", "https://oauth.example.com/token") {
		t.Fatal("non-credential TOKEN_ENDPOINT URL must not trigger PLAINTEXT_SECRET")
	}

	// Summary helper must be concise (<= 5 lines).
	sum := FormatReportSummary(rep)
	if lines := strings.Split(strings.TrimSpace(sum), "\n"); len(lines) > 5 {
		t.Fatalf("FormatReportSummary too verbose (%d lines):\n%s", len(lines), sum)
	}

	// 3. TOML inline table & trailing comment preservation round-trip.
	tomlPath := filepath.Join(t.TempDir(), "inline.toml")
	origTOML := `model = "gpt-5"

[mcp_servers]
inline_fs = { command = "npx", args = ["-y", "pkg"] } # inline server with args
inline_cmd = { command = "uvx" } # inline server without args

[mcp_servers.table_cmd]
command = "python" # keep trailing comment on wrap
`
	if err := os.WriteFile(tomlPath, []byte(origTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	wRep, err := WrapConfig(WrapConfigOptions{Path: tomlPath, BinaryPath: "wardcage", ConfigPath: filepath.Join(homeDir, "managed.yaml")})
	if err != nil {
		t.Fatalf("WrapConfig(inline TOML): %v", err)
	}
	if len(wRep.Files) != 1 || len(wRep.Files[0].WrappedServers) != 3 {
		t.Fatalf("expected 3 wrapped servers in inline TOML, got %+v", wRep.Files)
	}
	wrappedTOML, _ := os.ReadFile(tomlPath)
	wrappedStr := string(wrappedTOML)
	for _, want := range []string{
		`# inline server with args`,
		`# inline server without args`,
		`command = "wardcage" # keep trailing comment on wrap`,
		`"--config"`,
	} {
		if !strings.Contains(wrappedStr, want) {
			t.Fatalf("wrapped inline TOML missing %q:\n%s", want, wrappedStr)
		}
	}

	uRep, err := UnwrapConfig(UnwrapConfigOptions{Path: tomlPath})
	if err != nil {
		t.Fatalf("UnwrapConfig(inline TOML): %v", err)
	}
	if len(uRep.Files[0].UnwrappedServers) != 3 {
		t.Fatalf("expected 3 unwrapped servers, got %+v", uRep.Files[0])
	}
	unwrappedTOML, _ := os.ReadFile(tomlPath)
	parsedAfter, err := parseTOMLMCPServers(unwrappedTOML)
	if err != nil || len(parsedAfter) != 3 {
		t.Fatalf("parseTOMLMCPServers after unwrap failed: %+v err=%v\n%s", parsedAfter, err, string(unwrappedTOML))
	}
	if parsedAfter[0].Command != "npx" || len(parsedAfter[0].Args) != 2 {
		t.Fatalf("inline_fs mismatch after unwrap: %+v", parsedAfter[0])
	}
	if parsedAfter[1].Command != "uvx" || len(parsedAfter[1].Args) != 0 {
		t.Fatalf("inline_cmd mismatch after unwrap: %+v", parsedAfter[1])
	}
	if parsedAfter[2].Command != "python" || len(parsedAfter[2].Args) != 0 {
		t.Fatalf("table_cmd mismatch after unwrap: %+v", parsedAfter[2])
	}
}

func TestM1D_ConfigScan_URLSecrets_And_ZeroFP(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp.json")
	passSecret := "s3cr3t" + "_pass_999"
	tokSecret := "tok_" + "live_secret_888"
	apiKeySecret := "ak_" + "prod_value_777"

	rawCfg := `{
  "mcpServers": {
    "bad_userinfo": {
      "url": "https://admin:` + passSecret + `@mcp.example.com/sse"
    },
    "bad_query": {
      "url": "https://mcp.example.com/sse?v=2&token=` + tokSecret + `&api_key=` + apiKeySecret + `"
    },
    "benign_remote": {
      "url": "https://mcp.example.com/sse?v=2&key=v2&auth=oauth&token=${API_TOKEN}"
    },
    "benign_git_user": {
      "url": "https://git@github.com/org/mcp.git"
    }
  }
}`
	if err := os.WriteFile(cfgPath, []byte(rawCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanConfig(ConfigScanOptions{Paths: []string{cfgPath}})
	if err != nil {
		t.Fatalf("ScanConfig: %v", err)
	}

	var sawUserinfo, sawToken, sawAPIKey, sawBenignFalse bool
	for _, f := range rep.Findings {
		if f.RuleID == ConfigRulePlaintextSecret {
			switch f.ServerName {
			case "bad_userinfo":
				sawUserinfo = true
			case "bad_query":
				if strings.Contains(f.Excerpt, "token=") {
					sawToken = true
				}
				if strings.Contains(f.Excerpt, "api_key=") {
					sawAPIKey = true
				}
			case "benign_remote", "benign_git_user":
				sawBenignFalse = true
			}
		}
	}
	if !sawUserinfo || !sawToken || !sawAPIKey {
		t.Fatalf("expected URL userinfo + query secrets detected, got %+v", rep.Findings)
	}
	if sawBenignFalse {
		t.Fatalf("benign URL parameters/userinfo triggered false positive: %+v", rep.Findings)
	}

	// Verify plaintext secrets never appear unmasked in terminal, JSON, or SARIF outputs.
	term := FormatReportTerminal(rep)
	jsonBytes, err := FormatReportJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	sarifBytes, err := FormatReportSARIF(rep, "0.5.0")
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range []string{passSecret, tokSecret, apiKeySecret} {
		if strings.Contains(term, sec) || strings.Contains(string(jsonBytes), sec) || strings.Contains(string(sarifBytes), sec) {
			t.Fatalf("scan report leaked plaintext URL secret %q", sec)
		}
	}
}

func TestM1D_WrapRemote_JSONC_TOML_HeadersAndUnwrapPriority(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)

	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(stateDir, "managed.yaml")
	if err := os.WriteFile(policyPath, []byte(`version: 1
daemon:
  listen: 127.0.0.1:9797
servers:
  oc_remote:
    transport: streamable-http
    upstream_url: https://policy-fallback.example.com/mcp
  toml_remote:
    transport: streamable-http
    upstream_url: https://toml-policy.example.com/mcp
`), 0o600); err != nil {
		t.Fatal(err)
	}

	jsoncPath := filepath.Join(homeDir, ".config", "opencode", "opencode.jsonc")
	tomlPath := filepath.Join(homeDir, ".codex", "config.toml")
	antigravityPath := filepath.Join(homeDir, ".gemini", "antigravity", "mcp_config.json")

	origJSONC := `{
  // OpenCode remote comment
  "mcp": {
    "oc_remote": {
      "type": "remote",
      "url": "https://api.example.com/mcp", // keep comment
      "headers": {
        "Authorization": "Bearer ${env:API_KEY}",
        "X-Tenant": "acme",
      },
    },
  },
}
`
	origTOML := `# Codex remote
[mcp_servers.toml_remote]
url = "https://toml.example.com/mcp" # inline url comment

[mcp_servers.toml_remote.headers]
X-Custom = "val-1"
`
	origAG := `{
  "mcpServers": {
    "ag_remote": {
      "serverUrl": "https://ag.example.com/mcp",
      "headers": {
        "X-AG": "keep-me"
      }
    }
  }
}
`
	for p, body := range map[string]string{
		jsoncPath:       origJSONC,
		tomlPath:        origTOML,
		antigravityPath: origAG,
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Default WrapRemote=false skips remote servers without altering files.
	skipRep, err := WrapConfig(WrapConfigOptions{
		HomeDir:    homeDir,
		ConfigPath: policyPath,
		StateDir:   stateDir,
	})
	if err != nil {
		t.Fatalf("WrapConfig(default): %v", err)
	}
	for _, fr := range skipRep.Files {
		if fr.Changed || len(fr.WrappedServers) != 0 || len(fr.SkippedServers) == 0 {
			t.Fatalf("expected remote servers skipped when WrapRemote=false, got %+v", fr)
		}
	}

	// 2. WrapRemote=true wraps JSON/JSONC/TOML, preserves headers & comments, uses daemon.listen port 9797,
	//    and persists remote_upstreams.json (0600).
	wrapRep, err := WrapConfig(WrapConfigOptions{
		HomeDir:    homeDir,
		ConfigPath: policyPath,
		StateDir:   stateDir,
		WrapRemote: true,
	})
	if err != nil {
		t.Fatalf("WrapConfig(WrapRemote): %v", err)
	}
	for _, fr := range wrapRep.Files {
		if !fr.Changed || len(fr.WrappedServers) != 1 {
			t.Fatalf("expected 1 wrapped remote server in %s, got %+v", fr.FilePath, fr)
		}
	}

	gotJSONC, _ := os.ReadFile(jsoncPath)
	if !strings.Contains(string(gotJSONC), `"http://127.0.0.1:9797/mcp/oc_remote"`) ||
		!strings.Contains(string(gotJSONC), `"Authorization": "Bearer ${env:API_KEY}"`) ||
		!strings.Contains(string(gotJSONC), `// OpenCode remote comment`) ||
		!strings.Contains(string(gotJSONC), `// keep comment`) {
		t.Fatalf("wrapped JSONC remote mismatch:\n%s", string(gotJSONC))
	}

	gotTOML, _ := os.ReadFile(tomlPath)
	if !strings.Contains(string(gotTOML), `url = "http://127.0.0.1:9797/mcp/toml_remote" # inline url comment`) ||
		!strings.Contains(string(gotTOML), `X-Custom = "val-1"`) {
		t.Fatalf("wrapped TOML remote mismatch:\n%s", string(gotTOML))
	}

	gotAG, _ := os.ReadFile(antigravityPath)
	if !strings.Contains(string(gotAG), `"serverUrl": "http://127.0.0.1:9797/mcp/ag_remote"`) ||
		!strings.Contains(string(gotAG), `"X-AG": "keep-me"`) {
		t.Fatalf("wrapped Antigravity serverUrl mismatch:\n%s", string(gotAG))
	}

	// Verify remote_upstreams.json exists with 0600 permissions (POSIX).
	upstreamsPath := filepath.Join(stateDir, "remote_upstreams.json")
	info, err := os.Stat(upstreamsPath)
	if err != nil {
		t.Fatalf("expected remote_upstreams.json: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("remote_upstreams.json permissions too broad: %o", info.Mode().Perm())
	}

	// 3. Unwrap priority test:
	//    Priority 2 (UpstreamURLs) > Priority 3 (remote_upstreams.json) > Priority 4 (managed.yaml)
	if _, err := UnwrapConfig(UnwrapConfigOptions{
		Path:         jsoncPath,
		StateDir:     stateDir,
		UpstreamURLs: map[string]string{"oc_remote": "https://explicit-override.example.com/mcp"},
	}); err != nil {
		t.Fatalf("UnwrapConfig(explicit UpstreamURLs): %v", err)
	}
	afterExplicit, _ := os.ReadFile(jsoncPath)
	if !strings.Contains(string(afterExplicit), `"https://explicit-override.example.com/mcp"`) {
		t.Fatalf("expected explicit UpstreamURLs priority to win, got:\n%s", string(afterExplicit))
	}

	// Priority 3: remote_upstreams.json beats managed.yaml fallback on tomlPath
	if _, err := UnwrapConfig(UnwrapConfigOptions{
		Path:     tomlPath,
		StateDir: stateDir,
	}); err != nil {
		t.Fatalf("UnwrapConfig(remote_upstreams.json): %v", err)
	}
	afterStored, _ := os.ReadFile(tomlPath)
	if !strings.Contains(string(afterStored), `url = "https://toml.example.com/mcp"`) {
		t.Fatalf("expected remote_upstreams.json to restore original URL over policy fallback, got:\n%s", string(afterStored))
	}

	// Priority 1: --from-backup restores exact original bytes on antigravityPath
	if _, err := UnwrapConfig(UnwrapConfigOptions{
		Path:       antigravityPath,
		StateDir:   stateDir,
		FromBackup: true,
	}); err != nil {
		t.Fatalf("UnwrapConfig(--from-backup): %v", err)
	}
	afterBackup, _ := os.ReadFile(antigravityPath)
	if string(afterBackup) != origAG {
		t.Fatalf("expected --from-backup to restore exact bytes:\ngot:\n%s\nwant:\n%s", string(afterBackup), origAG)
	}

	// Priority 4: when remote_upstreams.json is deleted, policy upstream_url restores wrapped URL
	_ = os.Remove(upstreamsPath)
	wrappedBytes, _, err := TransformConfigBytesWithOptions(tomlPath, "toml", []byte(origTOML), TransformConfigOptions{
		Wrap:       true,
		WrapRemote: true,
		ProxyPort:  9797,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tomlPath, wrappedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapConfig(UnwrapConfigOptions{
		Path:     tomlPath,
		StateDir: stateDir,
	}); err != nil {
		t.Fatalf("UnwrapConfig(policy fallback): %v", err)
	}
	afterPolicyFallback, _ := os.ReadFile(tomlPath)
	if !strings.Contains(string(afterPolicyFallback), `url = "https://toml-policy.example.com/mcp"`) {
		t.Fatalf("expected policy upstream_url fallback, got:\n%s", string(afterPolicyFallback))
	}
}
