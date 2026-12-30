package initgen_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/initgen"
	"github.com/yingzhongshuoqi/mcp-guard/internal/policy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/sandbox"
	"github.com/yingzhongshuoqi/mcp-guard/internal/scanner"
)

func TestParsePresets(t *testing.T) {
	tests := []struct {
		in      string
		want    []string
		wantErr bool
	}{
		{in: "filesystem", want: []string{"filesystem"}},
		{in: "git,filesystem", want: []string{"filesystem", "git"}},
		{in: "GITHUB, git, filesystem, git", want: []string{"filesystem", "git", "github"}},
		{in: "all", want: []string{"filesystem", "git", "github"}},
		{in: "filesystem,all", want: []string{"filesystem", "git", "github"}},
		{in: "", wantErr: true},
		{in: "   ", wantErr: true},
		{in: "filesystem,,git", wantErr: true},
		{in: "filesystem,unknown", wantErr: true},
		{in: "postgres", wantErr: true},
	}

	for _, tc := range tests {
		got, err := initgen.ParsePresets(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParsePresets(%q): expected error, got %v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParsePresets(%q): unexpected error: %v", tc.in, err)
		}
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Fatalf("ParsePresets(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeModeAndClient(t *testing.T) {
	for _, valid := range []string{"strict", "STRICT", " observe "} {
		if _, err := initgen.NormalizeMode(valid); err != nil {
			t.Fatalf("NormalizeMode(%q): unexpected error: %v", valid, err)
		}
	}
	for _, bad := range []string{"", "permissive", "allow", "debug"} {
		if _, err := initgen.NormalizeMode(bad); err == nil {
			t.Fatalf("NormalizeMode(%q): expected error", bad)
		}
	}

	for _, valid := range []string{"claude", "cursor", "codex", "all", "none", " CLAUDE "} {
		if _, err := initgen.NormalizeClient(valid); err != nil {
			t.Fatalf("NormalizeClient(%q): unexpected error: %v", valid, err)
		}
	}
	for _, bad := range []string{"", "vscode", "windsurf", "json"} {
		if _, err := initgen.NormalizeClient(bad); err == nil {
			t.Fatalf("NormalizeClient(%q): expected error", bad)
		}
	}
}

func TestNormalizeWorkspaceAndFileURI(t *testing.T) {
	tests := []struct {
		raw     string
		want    string
		wantURI string
	}{
		{
			raw:     `c:\Users\Alice\My Project\`,
			want:    `C:/Users/Alice/My Project`,
			wantURI: `file:///C:/Users/Alice/My%20Project`,
		},
		{
			raw:     `D:/Allcodes/mcp-guard/`,
			want:    `D:/Allcodes/mcp-guard`,
			wantURI: `file:///D:/Allcodes/mcp-guard`,
		},
		{
			raw:     `/workspace/my app/`,
			want:    `/workspace/my app`,
			wantURI: `file:///workspace/my%20app`,
		},
		{
			raw:     `c:\`,
			want:    `C:/`,
			wantURI: `file:///C:/`,
		},
	}

	for _, tc := range tests {
		got, err := initgen.NormalizeWorkspace(tc.raw)
		if err != nil {
			t.Fatalf("NormalizeWorkspace(%q): unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeWorkspace(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		gotURI := initgen.WorkspaceFileURI(got)
		if gotURI != tc.wantURI {
			t.Fatalf("WorkspaceFileURI(%q) = %q, want %q", got, gotURI, tc.wantURI)
		}
	}

	// Verify generated file:// URI validates with sandbox.ValidateFileURI on the current OS.
	tmpWS := t.TempDir()
	normWS, err := initgen.NormalizeWorkspace(tmpWS)
	if err != nil {
		t.Fatalf("NormalizeWorkspace(t.TempDir()): %v", err)
	}
	uri := initgen.WorkspaceFileURI(normWS)
	if _, _, err := sandbox.ValidateFileURI([]string{normWS}, uri); err != nil {
		t.Fatalf("sandbox.ValidateFileURI(%q, %q) failed on %s: %v", normWS, uri, runtime.GOOS, err)
	}

	// Reject dangerous workspace paths.
	for _, bad := range []string{
		`\\server\share\proj`,
		`//server/share/proj`,
		`\\.\pipe\mcp`,
		`C:relative`,
		"bad\x00path",
	} {
		if _, err := initgen.NormalizeWorkspace(bad); err == nil {
			t.Fatalf("NormalizeWorkspace(%q): expected error", bad)
		}
	}
}

func TestGenerateMatrixPassesConfigLoadAndPolicyEngine(t *testing.T) {
	presetCases := [][]string{
		{"filesystem"},
		{"git"},
		{"github"},
		{"filesystem", "git"},
		{"all"},
	}
	modes := []string{initgen.ModeStrict, initgen.ModeObserve}
	workspaces := []string{
		`C:\Users\Developer\My Workspace`,
		`/home/dev/my workspace`,
	}

	for _, presets := range presetCases {
		for _, mode := range modes {
			for _, ws := range workspaces {
				res, err := initgen.Generate(initgen.Options{
					Presets:    presets,
					Mode:       mode,
					Workspace:  ws,
					ConfigPath: filepath.Join(t.TempDir(), "mcp-guard.yaml"),
					Client:     initgen.ClientAll,
				})
				if err != nil {
					t.Fatalf("Generate(presets=%v mode=%s ws=%q): %v", presets, mode, ws, err)
				}

				yamlPath := filepath.Join(t.TempDir(), "mcp-guard.yaml")
				if err := os.WriteFile(yamlPath, []byte(res.YAML), 0o600); err != nil {
					t.Fatalf("write temp yaml: %v", err)
				}

				cfg, err := config.Load(yamlPath)
				if err != nil {
					t.Fatalf("config.Load failed for presets=%v mode=%s ws=%q: %v\nYAML:\n%s",
						presets, mode, ws, err, res.YAML)
				}

				eng, err := policy.NewEngine(cfg)
				if err != nil {
					t.Fatalf("policy.NewEngine failed for presets=%v mode=%s ws=%q: %v\nYAML:\n%s",
						presets, mode, ws, err, res.YAML)
				}

				if cfg.Security.DefaultAction != config.DefaultActionDeny {
					t.Fatalf("expected default_action=deny, got %q", cfg.Security.DefaultAction)
				}
				if len(cfg.Security.AllowedWorkspaceRoots) != 1 || cfg.Security.AllowedWorkspaceRoots[0] != res.Workspace {
					t.Fatalf("unexpected allowed_workspace_roots: %v (want [%q])", cfg.Security.AllowedWorkspaceRoots, res.Workspace)
				}

				wantTOFU := mode == initgen.ModeObserve
				for _, srvID := range res.Presets {
					srv, ok := cfg.Servers[srvID]
					if !ok {
						t.Fatalf("missing server %q in parsed config", srvID)
					}
					if srv.TrustOnFirstUse != wantTOFU {
						t.Fatalf("server %q trust_on_first_use = %v, want %v", srvID, srv.TrustOnFirstUse, wantTOFU)
					}
				}

				if mode == initgen.ModeObserve {
					for _, needle := range []string{"mcp-guard audit verify", "mcp-guard trust", "trust_on_first_use: false"} {
						if !strings.Contains(res.YAML, needle) {
							t.Fatalf("observe mode YAML missing convergence comment %q", needle)
						}
					}
				}

				if fsSrv, ok := cfg.Servers["filesystem"]; ok {
					assertToolHITL(t, fsSrv, "write_file", true)
					// Verify CEL condition evaluates cleanly on safe vs traversal paths.
					evalRes, err := eng.EvaluateToolCall(context.Background(), "filesystem", "write_file",
						json.RawMessage(`{"path":"`+res.Workspace+`/notes.txt"}`))
					if err != nil {
						t.Fatalf("EvaluateToolCall safe write_file failed: %v", err)
					}
					if !evalRes.Allowed || !evalRes.RequireHITL {
						t.Fatalf("expected write_file allowed with RequireHITL=true, got %+v", evalRes)
					}
					if _, err := eng.EvaluateToolCall(context.Background(), "filesystem", "write_file",
						json.RawMessage(`{"path":"../etc/passwd"}`)); err == nil {
						t.Fatalf("expected traversal path to be rejected by write_file cel_condition")
					}
				}

				if gitSrv, ok := cfg.Servers["git"]; ok {
					assertToolHITL(t, gitSrv, "git_push", true)
					assertToolHITL(t, gitSrv, "git_commit", true)
				}

				if ghSrv, ok := cfg.Servers["github"]; ok {
					if ghSrv.Transport != "streamable-http" {
						t.Fatalf("github transport = %q, want streamable-http", ghSrv.Transport)
					}
					if !ghSrv.UntrustedSource {
						t.Fatalf("github untrusted_source must be true")
					}
					if ghSrv.AllowPrivateUpstream {
						t.Fatalf("github allow_private_upstream must be false")
					}
					if ghSrv.InjectedSecrets["GITHUB_TOKEN"] != "env:GITHUB_TOKEN" {
						t.Fatalf("github injected_secrets = %v, want GITHUB_TOKEN=env:GITHUB_TOKEN", ghSrv.InjectedSecrets)
					}
					assertToolHITL(t, ghSrv, "create_issue_comment", true)
				}
			}
		}
	}
}

func TestClientSnippetsAreValidAndPassConfigScanCleanly(t *testing.T) {
	ws := filepath.Join(t.TempDir(), "project-alpha")
	cfgPath := filepath.Join(t.TempDir(), "mcp-guard.yaml")

	res, err := initgen.Generate(initgen.Options{
		Presets:    []string{"all"},
		Mode:       initgen.ModeStrict,
		Workspace:  ws,
		ConfigPath: cfgPath,
		Client:     initgen.ClientAll,
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	// Verify individual clients too.
	claudeRes, err := initgen.Generate(initgen.Options{
		Presets:    []string{"all"},
		Mode:       initgen.ModeStrict,
		Workspace:  ws,
		ConfigPath: cfgPath,
		Client:     initgen.ClientClaude,
	})
	if err != nil {
		t.Fatalf("Generate claude: %v", err)
	}
	jsonPart := extractAfterHeader(claudeRes.ClientSnippets)
	if !json.Valid([]byte(jsonPart)) {
		t.Fatalf("Claude snippet is not valid JSON:\n%s", jsonPart)
	}

	cursorRes, err := initgen.Generate(initgen.Options{
		Presets:    []string{"all"},
		Mode:       initgen.ModeStrict,
		Workspace:  ws,
		ConfigPath: cfgPath,
		Client:     initgen.ClientCursor,
	})
	if err != nil {
		t.Fatalf("Generate cursor: %v", err)
	}
	if !strings.Contains(cursorRes.ClientSnippets, "Cursor") || !strings.Contains(cursorRes.ClientSnippets, "mcpServers") {
		t.Fatalf("unexpected cursor snippet:\n%s", cursorRes.ClientSnippets)
	}

	codexRes, err := initgen.Generate(initgen.Options{
		Presets:    []string{"all"},
		Mode:       initgen.ModeStrict,
		Workspace:  ws,
		ConfigPath: cfgPath,
		Client:     initgen.ClientCodex,
	})
	if err != nil {
		t.Fatalf("Generate codex: %v", err)
	}
	tomlPart := extractAfterHeader(codexRes.ClientSnippets)
	for _, want := range []string{"[mcp_servers.filesystem]", "[mcp_servers.git]", "[mcp_servers.github]", "http://127.0.0.1:8787/mcp/github"} {
		if !strings.Contains(tomlPart, want) {
			t.Fatalf("Codex TOML snippet missing %q:\n%s", want, tomlPart)
		}
	}

	// Feed generated JSON and TOML snippets into scanner.ScanConfig and verify ZERO findings!
	scanDir := t.TempDir()
	jsonFile := filepath.Join(scanDir, "mcp.json")
	tomlFile := filepath.Join(scanDir, "config.toml")
	if err := os.WriteFile(jsonFile, []byte(jsonPart), 0o600); err != nil {
		t.Fatalf("write jsonFile: %v", err)
	}
	if err := os.WriteFile(tomlFile, []byte(tomlPart), 0o600); err != nil {
		t.Fatalf("write tomlFile: %v", err)
	}

	report, err := scanner.ScanConfig(scanner.ConfigScanOptions{
		Paths: []string{jsonFile, tomlFile},
	})
	if err != nil {
		t.Fatalf("scanner.ScanConfig failed on generated snippets: %v", err)
	}
	if report.Summary.FilesScanned != 2 {
		t.Fatalf("expected 2 scanned files, got %d", report.Summary.FilesScanned)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("expected 0 security findings on generated snippets, got %d: %+v", len(report.Findings), report.Findings)
	}

	// Verify ClientNone produces empty snippets and NextSteps contains expected guidance.
	noneRes, err := initgen.Generate(initgen.Options{
		Presets:    []string{"filesystem"},
		Mode:       initgen.ModeStrict,
		Workspace:  ws,
		ConfigPath: cfgPath,
		Client:     initgen.ClientNone,
	})
	if err != nil {
		t.Fatalf("Generate none: %v", err)
	}
	if noneRes.ClientSnippets != "" {
		t.Fatalf("expected empty ClientSnippets for client=none, got %q", noneRes.ClientSnippets)
	}
	for _, needle := range []string{"mcp-guard daemon", "mcp-guard ui", "mcp-guard trust filesystem", "mcp-guard scan"} {
		if !strings.Contains(noneRes.NextSteps, needle) {
			t.Fatalf("NextSteps missing %q:\n%s", needle, noneRes.NextSteps)
		}
	}
	if !strings.Contains(res.NextSteps, "mcp-guard proxy") {
		t.Fatalf("all-preset NextSteps should mention mcp-guard proxy for github HTTP server:\n%s", res.NextSteps)
	}

	// Verify zh bilingual output is also valid YAML + snippets.
	zhRes, err := initgen.Generate(initgen.Options{
		Presets:    []string{"all"},
		Mode:       initgen.ModeObserve,
		Workspace:  ws,
		ConfigPath: cfgPath,
		Client:     initgen.ClientAll,
		Lang:       "zh",
	})
	if err != nil {
		t.Fatalf("Generate zh: %v", err)
	}
	if !strings.Contains(zhRes.NextSteps, "后续 30 秒上手步骤") || !strings.Contains(zhRes.YAML, "先观察再收敛") {
		t.Fatalf("expected zh localized guidance in initgen output")
	}
	zhPath := filepath.Join(t.TempDir(), "zh-observe.yaml")
	if err := os.WriteFile(zhPath, []byte(zhRes.YAML), 0o600); err != nil {
		t.Fatalf("write zh-observe.yaml: %v", err)
	}
	zhCfg, err := config.Load(zhPath)
	if err != nil {
		t.Fatalf("config.Load(zh-observe.yaml): %v", err)
	}
	if _, err := policy.NewEngine(zhCfg); err != nil {
		t.Fatalf("policy.NewEngine(zh-observe.yaml): %v", err)
	}
}

func assertToolHITL(t *testing.T, srv config.ServerConfig, toolName string, wantHITL bool) {
	t.Helper()
	for _, tool := range srv.AllowTools {
		if tool.Name == toolName {
			if tool.RequireHitl != wantHITL {
				t.Fatalf("tool %q require_hitl = %v, want %v", toolName, tool.RequireHitl, wantHITL)
			}
			return
		}
	}
	t.Fatalf("tool %q not found in allow_tools", toolName)
}

func extractAfterHeader(snippet string) string {
	idx := strings.Index(snippet, "\n")
	if idx < 0 {
		return snippet
	}
	return strings.TrimSpace(snippet[idx+1:])
}
