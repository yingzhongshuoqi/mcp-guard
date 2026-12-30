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
			writeTool := byName["write_file"]
			if !writeTool.RequireHitl || writeTool.RiskLevel != "high" {
				t.Fatalf("write_file must have risk_level=high and require_hitl=true, got %+v", writeTool)
			}
			if len(writeTool.Tags) != 1 || writeTool.Tags[0] != "write_fs" {
				t.Fatalf("write_file tags = %v, want [write_fs]", writeTool.Tags)
			}

			editTool := byName["edit_file"]
			if !editTool.RequireHitl || editTool.RiskLevel != "high" {
				t.Fatalf("edit_file must have risk_level=high and require_hitl=true, got %+v", editTool)
			}
			if len(editTool.Tags) != 1 || editTool.Tags[0] != "write_fs" {
				t.Fatalf("edit_file tags = %v, want [write_fs]", editTool.Tags)
			}

			// AUD-05: github preset defaults to forward_client_auth: true for OAuth 401 discovery
			// and keeps optional GITHUB_TOKEN PAT config commented out.
			ghSrv := cfg.Servers[initgen.PresetGitHub]
			if !ghSrv.ForwardClientAuth {
				t.Fatalf("github preset forward_client_auth = false, want true")
			}
			if ghSrv.AuthBearerSecret != "" || len(ghSrv.InjectedSecrets) != 0 {
				t.Fatalf("github preset should not force static PAT auth by default, got auth_bearer_secret=%q injected_secrets=%+v", ghSrv.AuthBearerSecret, ghSrv.InjectedSecrets)
			}
			if !strings.Contains(res.YAML, `#   GITHUB_TOKEN: "env:GITHUB_TOKEN"`) || !strings.Contains(res.YAML, `# auth_bearer_secret: "GITHUB_TOKEN"`) {
				t.Fatalf("github preset YAML missing commented optional PAT example")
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
