package initgen_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/initgen"
	"github.com/yingzhongshuoqi/mcp-guard/internal/policy"
)

func TestWave1InitgenFilesystemToolsGitHubAuthAndBinaryPath(t *testing.T) {
	ws := t.TempDir()

	for _, mode := range []string{initgen.ModeStrict, initgen.ModeObserve} {
		t.Run("mode_"+mode, func(t *testing.T) {
			res, err := initgen.Generate(initgen.Options{
				Presets:    []string{initgen.PresetAll},
				Mode:       mode,
				Workspace:  ws,
				ConfigPath: filepath.Join(ws, "mcp-guard.yaml"),
				BinaryPath: `C:/Program Files/mcp-guard/mcp-guard.exe`,
				Client:     initgen.ClientAll,
				Lang:       "en",
			})
			if err != nil {
				t.Fatalf("Generate(%s): %v", mode, err)
			}

			cfgPath := filepath.Join(t.TempDir(), "mcp-guard.yaml")
			if err := os.WriteFile(cfgPath, []byte(res.YAML), 0o600); err != nil {
				t.Fatalf("write generated yaml: %v", err)
			}
			cfg, err := config.Load(cfgPath)
			if err != nil {
				t.Fatalf("config.Load failed: %v", err)
			}
			if _, err := policy.NewEngine(cfg); err != nil {
				t.Fatalf("policy.NewEngine failed: %v", err)
			}

			// UX-06: strict & observe filesystem presets include modern @modelcontextprotocol/server-filesystem tools.
			fsSrv := cfg.Servers[initgen.PresetFilesystem]
			byName := make(map[string]config.AllowToolConfig, len(fsSrv.AllowTools))
			for _, tool := range fsSrv.AllowTools {
				byName[tool.Name] = tool
			}
			for _, required := range []string{"read_file", "list_directory", "search_files", "read_text_file", "directory_tree", "get_file_info", "write_file", "edit_file"} {
				if _, ok := byName[required]; !ok {
					t.Fatalf("mode %s filesystem preset missing tool %q", mode, required)
				}
			}
			editTool := byName["edit_file"]
			if !editTool.RequireHitl || editTool.RiskLevel != "high" {
				t.Fatalf("edit_file must have risk_level=high and require_hitl=true, got %+v", editTool)
			}
			hasFSWrite, hasWriteFS := false, false
			for _, tag := range editTool.Tags {
				if tag == "filesystem_write" {
					hasFSWrite = true
				}
				if tag == "write_fs" {
					hasWriteFS = true
				}
			}
			if !hasFSWrite || !hasWriteFS {
				t.Fatalf("edit_file tags must include filesystem_write and write_fs, got %v", editTool.Tags)
			}

			// PROTO-01: github preset declares auth_bearer_secret: GITHUB_TOKEN.
			ghSrv := cfg.Servers[initgen.PresetGitHub]
			if ghSrv.AuthBearerSecret != "GITHUB_TOKEN" {
				t.Fatalf("github preset auth_bearer_secret = %q, want GITHUB_TOKEN", ghSrv.AuthBearerSecret)
			}
			if ghSrv.InjectedSecrets["GITHUB_TOKEN"] != "env:GITHUB_TOKEN" {
				t.Fatalf("github preset injected_secrets = %+v", ghSrv.InjectedSecrets)
			}

			// UX-06: BinaryPath populates both JSON and TOML client snippets.
			if !strings.Contains(res.ClientSnippets, `"command": "C:/Program Files/mcp-guard/mcp-guard.exe"`) {
				t.Fatalf("JSON snippet did not use BinaryPath:\n%s", res.ClientSnippets)
			}
			if !strings.Contains(res.ClientSnippets, `command = "C:/Program Files/mcp-guard/mcp-guard.exe"`) {
				t.Fatalf("TOML snippet did not use BinaryPath:\n%s", res.ClientSnippets)
			}
		})
	}

	// Default empty BinaryPath falls back to "mcp-guard".
	resDefault, err := initgen.Generate(initgen.Options{
		Presets:   []string{initgen.PresetFilesystem},
		Mode:      initgen.ModeStrict,
		Workspace: ws,
		Client:    initgen.ClientClaude,
	})
	if err != nil {
		t.Fatalf("Generate default BinaryPath: %v", err)
	}
	jsonPart := resDefault.ClientSnippets[strings.Index(resDefault.ClientSnippets, "{"):]
	var parsed struct {
		MCPServers map[string]struct {
			Command string `json:"command"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(jsonPart), &parsed); err != nil {
		t.Fatalf("unmarshal snippet json: %v\n%s", err, jsonPart)
	}
	if parsed.MCPServers["filesystem"].Command != "mcp-guard" {
		t.Fatalf("expected default command \"mcp-guard\", got %q", parsed.MCPServers["filesystem"].Command)
	}
}
