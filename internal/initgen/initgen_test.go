package initgen_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/initgen"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/sandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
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
			raw:     `D:/Allcodes/wardcage/`,
			want:    `D:/Allcodes/wardcage`,
			wantURI: `file:///D:/Allcodes/wardcage`,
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
					ConfigPath: filepath.Join(t.TempDir(), "wardcage.yaml"),
					Client:     initgen.ClientAll,
				})
				if err != nil {
					t.Fatalf("Generate(presets=%v mode=%s ws=%q): %v", presets, mode, ws, err)
				}

				yamlPath := filepath.Join(t.TempDir(), "wardcage.yaml")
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
					for _, needle := range []string{"wardcage audit verify", "wardcage trust", "trust_on_first_use: false"} {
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
					if !ghSrv.ForwardClientAuth {
						t.Fatalf("github forward_client_auth must be true for OAuth 401 discovery")
					}
					if ghSrv.AuthBearerSecret != "" || len(ghSrv.InjectedSecrets) != 0 {
						t.Fatalf("github preset should leave PAT injection commented by default, got auth_bearer_secret=%q injected_secrets=%v", ghSrv.AuthBearerSecret, ghSrv.InjectedSecrets)
					}
					if !strings.Contains(res.YAML, `#   GITHUB_TOKEN: "env:GITHUB_TOKEN"`) || !strings.Contains(res.YAML, `# auth_bearer_secret: "GITHUB_TOKEN"`) {
						t.Fatalf("github preset missing commented PAT example in YAML")
					}
					assertToolHITL(t, ghSrv, "create_issue_comment", true)
					for _, tool := range ghSrv.AllowTools {
						if tool.Name == "create_issue_comment" {
							if !slices.Equal(tool.Tags, []string{"external_write", "network_egress"}) {
								t.Fatalf("create_issue_comment tags = %v, want [external_write network_egress]", tool.Tags)
							}
						}
					}
				}

				if !slices.Equal(cfg.Security.TaintPolicy.BlockTagsWhenTainted, []string{"shell_exec"}) {
					t.Fatalf("block_tags_when_tainted = %v, want [shell_exec]", cfg.Security.TaintPolicy.BlockTagsWhenTainted)
				}
				if !slices.Equal(cfg.Security.TaintPolicy.RequireHitlTagsWhenTainted, []string{"write_fs", "git_write", "network_egress", "external_write"}) {
					t.Fatalf("require_hitl_tags_when_tainted = %v, want [write_fs git_write network_egress external_write]", cfg.Security.TaintPolicy.RequireHitlTagsWhenTainted)
				}

				// AUD-05: In all-preset mode, reading untrusted GitHub content and then calling git_push
				// or create_issue_comment must trigger fresh HITL instead of deadlocking with -32016.
				if _, hasGit := cfg.Servers["git"]; hasGit {
					if _, hasGH := cfg.Servers["github"]; hasGH {
						tainted := policy.TaintState{
							SessionID:    "sess-taint-collab",
							TaintFlags:   policy.TaintUntrustedExternal,
							ActiveTaints: []string{"TAINT_UNTRUSTED_EXTERNAL"},
							TaintEpoch:   1,
						}
						pushRes, err := eng.EvaluateToolCall(context.Background(), "git", "git_push",
							json.RawMessage(`{"repo_path":"`+res.Workspace+`"}`))
						if err != nil {
							t.Fatalf("EvaluateToolCall(git_push): %v", err)
						}
						reqHITL, terr := policy.EvaluateTaintForTool(tainted, cfg.Security.TaintPolicy, pushRes)
						if terr != nil || !reqHITL {
							t.Fatalf("expected tainted git_push to require fresh HITL without -32016 deadlock, got reqHITL=%v err=%v", reqHITL, terr)
						}
						commentRes, err := eng.EvaluateToolCall(context.Background(), "github", "create_issue_comment",
							json.RawMessage(`{"body":"hello"}`))
						if err != nil {
							t.Fatalf("EvaluateToolCall(create_issue_comment): %v", err)
						}
						reqHITL, terr = policy.EvaluateTaintForTool(tainted, cfg.Security.TaintPolicy, commentRes)
						if terr != nil || !reqHITL {
							t.Fatalf("expected tainted create_issue_comment to require fresh HITL without -32016 deadlock, got reqHITL=%v err=%v", reqHITL, terr)
						}
					}
				}
			}
		}
	}
}

func TestClientSnippetsAreValidAndPassConfigScanCleanly(t *testing.T) {
	ws := filepath.Join(t.TempDir(), "project-alpha")
	cfgPath := filepath.Join(t.TempDir(), "wardcage.yaml")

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
	for _, needle := range []string{"wardcage daemon", "wardcage ui", "wardcage trust filesystem", "wardcage scan"} {
		if !strings.Contains(noneRes.NextSteps, needle) {
			t.Fatalf("NextSteps missing %q:\n%s", needle, noneRes.NextSteps)
		}
	}
	if !strings.Contains(res.NextSteps, "wardcage proxy") {
		t.Fatalf("all-preset NextSteps should mention wardcage proxy for github HTTP server:\n%s", res.NextSteps)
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

func TestGenerateProfilesAndManagedPolicy(t *testing.T) {
	ws := t.TempDir()
	normWS, err := initgen.NormalizeWorkspace(ws)
	if err != nil {
		t.Fatal(err)
	}

	// 1. NormalizeProfile validation
	for _, valid := range []string{"guarded", "GUARDED", "observe", "strict"} {
		if _, err := initgen.NormalizeProfile(valid); err != nil {
			t.Fatalf("NormalizeProfile(%q): unexpected error: %v", valid, err)
		}
	}
	if _, err := initgen.NormalizeProfile("permissive"); err == nil {
		t.Fatal("expected error for invalid profile")
	}

	// 2. Generate with --profile guarded|observe|strict
	for _, prof := range []string{initgen.ProfileGuarded, initgen.ProfileObserve, initgen.ProfileStrict} {
		res, err := initgen.Generate(initgen.Options{
			Presets:    []string{initgen.PresetAll},
			Profile:    prof,
			Workspace:  ws,
			ConfigPath: filepath.Join(t.TempDir(), "wardcage.yaml"),
			Client:     initgen.ClientAll,
		})
		if err != nil {
			t.Fatalf("Generate(profile=%s): %v", prof, err)
		}
		if res.Profile != prof {
			t.Fatalf("Result.Profile = %q, want %q", res.Profile, prof)
		}
		if !strings.Contains(res.YAML, `namespace_prefix: "auto"`) {
			t.Fatalf("profile %s YAML missing namespace_prefix: auto:\n%s", prof, res.YAML)
		}
		if prof == initgen.ProfileGuarded && !strings.Contains(res.YAML, `mode: "contextual"`) {
			t.Fatalf("guarded YAML missing contextual classifier mode:\n%s", res.YAML)
		}

		p := filepath.Join(t.TempDir(), "wardcage.yaml")
		if err := os.WriteFile(p, []byte(res.YAML), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(p)
		if err != nil {
			t.Fatalf("config.Load(profile=%s): %v\n%s", prof, err, res.YAML)
		}
		if cfg.EffectiveProfile() != prof {
			t.Fatalf("cfg.EffectiveProfile() = %q, want %q", cfg.EffectiveProfile(), prof)
		}
		if cfg.Security.NamespacePrefixMode != "auto" {
			t.Fatalf("NamespacePrefixMode = %q, want auto", cfg.Security.NamespacePrefixMode)
		}
		if _, err := policy.NewEngine(cfg); err != nil {
			t.Fatalf("policy.NewEngine(profile=%s): %v", prof, err)
		}
	}

	// 3. GenerateManagedPolicy from ScanConfig report
	clientDir := t.TempDir()
	clientCfgPath := filepath.Join(clientDir, "mcp.json")
	clientJSON := `{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "` + normWS + `"],
      "env": {
        "LOG_LEVEL": "info",
        "FS_TOKEN": "${env:FS_TOKEN}"
      }
    },
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_TOKEN": "ghp_TransitionalTestSecret12345",
        "MODE": "ro"
      }
    },
    "remote_api": {
      "url": "https://mcp.example.com/mcp"
    }
  }
}`
	if err := os.WriteFile(clientCfgPath, []byte(clientJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := scanner.ScanConfig(scanner.ConfigScanOptions{Paths: []string{clientCfgPath}})
	if err != nil {
		t.Fatalf("ScanConfig: %v", err)
	}

	managedYAML, err := initgen.GenerateManagedPolicy(report, "guarded", ws)
	if err != nil {
		t.Fatalf("GenerateManagedPolicy: %v", err)
	}

	managedPath := filepath.Join(t.TempDir(), "managed.yaml")
	if err := os.WriteFile(managedPath, []byte(managedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	mCfg, err := config.Load(managedPath)
	if err != nil {
		t.Fatalf("config.Load(managed.yaml): %v\n%s", err, managedYAML)
	}
	if mCfg.EffectiveProfile() != "guarded" || mCfg.Security.NamespacePrefixMode != "auto" {
		t.Fatalf("unexpected managed policy posture: profile=%q ns=%q", mCfg.EffectiveProfile(), mCfg.Security.NamespacePrefixMode)
	}
	if mCfg.Security.ClassifierHook.Mode != "contextual" || !mCfg.Security.ClassifierHook.Enabled {
		t.Fatalf("expected contextual classifier enabled in managed.yaml, got %+v", mCfg.Security.ClassifierHook)
	}

	fsSrv, ok := mCfg.Servers["filesystem"]
	if !ok {
		t.Fatal("missing filesystem server in managed.yaml")
	}
	if fsSrv.WorkspaceRoot != normWS {
		t.Fatalf("filesystem workspace_root = %q, want %q", fsSrv.WorkspaceRoot, normWS)
	}
	if !slices.Equal(fsSrv.ClientEnvAllowlist, []string{"FS_TOKEN"}) {
		t.Fatalf("filesystem client_env_allowlist = %v, want [FS_TOKEN]", fsSrv.ClientEnvAllowlist)
	}
	if !slices.Equal(fsSrv.PassthroughEnv, []string{"LOG_LEVEL"}) {
		t.Fatalf("filesystem passthrough_env = %v, want [LOG_LEVEL]", fsSrv.PassthroughEnv)
	}

	ghSrv, ok := mCfg.Servers["github"]
	if !ok || !ghSrv.UntrustedSource {
		t.Fatalf("github server must have untrusted_source=true, got %+v (ok=%v)", ghSrv, ok)
	}
	if !slices.Equal(ghSrv.ClientEnvAllowlist, []string{"GITHUB_TOKEN"}) {
		t.Fatalf("github client_env_allowlist = %v, want [GITHUB_TOKEN]", ghSrv.ClientEnvAllowlist)
	}
	if !slices.Equal(ghSrv.PassthroughEnv, []string{"MODE"}) {
		t.Fatalf("github passthrough_env = %v, want [MODE]", ghSrv.PassthroughEnv)
	}

	remSrv, ok := mCfg.Servers["remote_api"]
	if !ok || remSrv.Transport != "streamable-http" || remSrv.UpstreamURL != "https://mcp.example.com/mcp" || !remSrv.UntrustedSource {
		t.Fatalf("remote_api mismatch: %+v (ok=%v)", remSrv, ok)
	}

	if _, err := policy.NewEngine(mCfg); err != nil {
		t.Fatalf("policy.NewEngine(managed.yaml): %v", err)
	}
}

func TestGenerateManagedPolicyFromServers_AggregatesMultiProjectSameNameRoots(t *testing.T) {
	base := t.TempDir()
	projA := filepath.Join(base, "proj-a")
	projB := filepath.Join(base, "proj-b")
	projC := filepath.Join(base, "proj-c")
	projD := filepath.Join(base, "proj-d")
	for _, p := range []string{projA, projB, projC, projD} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	normA, err := initgen.NormalizeWorkspace(projA)
	if err != nil {
		t.Fatal(err)
	}
	normB, err := initgen.NormalizeWorkspace(projB)
	if err != nil {
		t.Fatal(err)
	}
	normC, err := initgen.NormalizeWorkspace(projC)
	if err != nil {
		t.Fatal(err)
	}
	normD, err := initgen.NormalizeWorkspace(projD)
	if err != nil {
		t.Fatal(err)
	}

	servers := []scanner.ParsedServerInfo{
		{
			Name:    "filesystem",
			Command: "npx",
			Args:    []string{"-y", "@modelcontextprotocol/server-filesystem", projB},
			Env:     map[string]string{"LOG_LEVEL": "info"},
		},
		{
			Name:    "filesystem",
			Command: "npx",
			Args:    []string{"-y", "@modelcontextprotocol/server-filesystem", projC, projD},
			Env:     map[string]string{"API_TOKEN": "${env:API_TOKEN}"},
		},
	}

	managedYAML, err := initgen.GenerateManagedPolicyFromServers(servers, "guarded", projA)
	if err != nil {
		t.Fatalf("GenerateManagedPolicyFromServers: %v", err)
	}

	cfgPath := filepath.Join(t.TempDir(), "managed.yaml")
	if err := os.WriteFile(cfgPath, []byte(managedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v\n%s", err, managedYAML)
	}

	for _, wantRoot := range []string{normA, normB, normC, normD} {
		if !slices.Contains(cfg.Security.AllowedWorkspaceRoots, wantRoot) {
			t.Fatalf("allowed_workspace_roots %v missing multi-project root %q", cfg.Security.AllowedWorkspaceRoots, wantRoot)
		}
	}
	fsSrv := cfg.Servers["filesystem"]
	if !slices.Equal(fsSrv.PassthroughEnv, []string{"LOG_LEVEL"}) {
		t.Fatalf("expected merged passthrough_env [LOG_LEVEL], got %v", fsSrv.PassthroughEnv)
	}
	if !slices.Equal(fsSrv.ClientEnvAllowlist, []string{"API_TOKEN"}) {
		t.Fatalf("expected merged client_env_allowlist [API_TOKEN], got %v", fsSrv.ClientEnvAllowlist)
	}
}

func TestMergeManagedPolicyFromServers_PreservesCommentsCustomRulesAndNonDowngrade(t *testing.T) {
	base := t.TempDir()
	projA := filepath.Join(base, "proj-a")
	projB := filepath.Join(base, "proj-b")
	for _, p := range []string{projA, projB} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	normA, _ := initgen.NormalizeWorkspace(projA)
	normB, _ := initgen.NormalizeWorkspace(projB)

	existingYAML := []byte(`# 顶层自定义注释：务必保留
version: 1
security:
  profile: "guarded"
  default_action: "allow"
  allowed_workspace_roots:
    - "` + normA + `" # 已有项目根目录注释
servers:
  filesystem:
    transport: "stdio"
    trust_on_first_use: false
    # 手写环境变量与沙箱定制
    client_env_allowlist:
      - "EXISTING_SECRET"
    sandbox:
      mode: "os"
      memory_limit_mb: 768
    injected_secrets:
      MY_KEY: "env:MY_KEY"
    allow_tools:
      - name: "write_file"
        risk_level: "high"
        require_hitl: true
        cel_condition: "!args.path.contains('forbidden')"
  remote_api:
    transport: "streamable-http"
    upstream_url: "https://custom.example.com/mcp"
    trust_on_first_use: false
`)

	discovered := []scanner.ParsedServerInfo{
		{
			Name:    "filesystem",
			Command: "npx",
			Args:    []string{"-y", "@modelcontextprotocol/server-filesystem", projB},
			Env: map[string]string{
				"EXISTING_SECRET": "${env:EXISTING_SECRET}",
				"NEW_SECRET":      "${env:NEW_SECRET}",
				"EXTRA_VAR":       "debug",
			},
		},
		{
			Name:    "git",
			Command: "uvx",
			Args:    []string{"mcp-server-git", "--repository", projB},
		},
	}

	merged, changed, err := initgen.MergeManagedPolicyFromServers(existingYAML, discovered, "guarded", projA, false)
	if err != nil {
		t.Fatalf("MergeManagedPolicyFromServers: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true on incremental merge")
	}

	for _, wantComment := range []string{
		"# 顶层自定义注释：务必保留",
		"# 已有项目根目录注释",
		"# 手写环境变量与沙箱定制",
		"!args.path.contains('forbidden')",
		"https://custom.example.com/mcp",
	} {
		if !strings.Contains(merged, wantComment) {
			t.Fatalf("merged YAML lost %q:\n%s", wantComment, merged)
		}
	}

	cfgPath := filepath.Join(t.TempDir(), "managed.yaml")
	if err := os.WriteFile(cfgPath, []byte(merged), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load(merged): %v\n%s", err, merged)
	}
	if !slices.Contains(cfg.Security.AllowedWorkspaceRoots, normA) || !slices.Contains(cfg.Security.AllowedWorkspaceRoots, normB) {
		t.Fatalf("expected both %q and %q in allowed_workspace_roots, got %v", normA, normB, cfg.Security.AllowedWorkspaceRoots)
	}
	fsSrv := cfg.Servers["filesystem"]
	if fsSrv.TrustOnFirstUse {
		t.Fatal("expected hand-customized trust_on_first_use=false on filesystem to be preserved")
	}
	if fsSrv.Sandbox.MemoryLimitMB != 768 {
		t.Fatalf("expected hand-customized memory_limit_mb=768 to be preserved, got %d", fsSrv.Sandbox.MemoryLimitMB)
	}
	if fsSrv.InjectedSecrets["MY_KEY"] != "env:MY_KEY" {
		t.Fatalf("expected injected_secrets preserved, got %+v", fsSrv.InjectedSecrets)
	}
	if len(fsSrv.AllowTools) != 1 || fsSrv.AllowTools[0].CelCondition != "!args.path.contains('forbidden')" {
		t.Fatalf("expected custom allow_tools/cel_condition preserved, got %+v", fsSrv.AllowTools)
	}
	if !slices.Equal(fsSrv.ClientEnvAllowlist, []string{"EXISTING_SECRET", "NEW_SECRET"}) {
		t.Fatalf("unexpected merged client_env_allowlist: %v", fsSrv.ClientEnvAllowlist)
	}
	if !slices.Equal(fsSrv.PassthroughEnv, []string{"EXTRA_VAR"}) {
		t.Fatalf("unexpected merged passthrough_env: %v", fsSrv.PassthroughEnv)
	}
	if _, hasGit := cfg.Servers["git"]; !hasGit {
		t.Fatal("expected newly discovered server git to be appended")
	}

	// Idempotent re-merge with no new items returns changed=false.
	merged2, changed2, err := initgen.MergeManagedPolicyFromServers([]byte(merged), discovered, "guarded", projA, false)
	if err != nil {
		t.Fatalf("MergeManagedPolicyFromServers 2: %v", err)
	}
	if changed2 || merged2 != merged {
		t.Fatalf("expected idempotent re-merge, got changed=%v", changed2)
	}

	// Strict/deny non-downgrade invariant: strict profile or default_action: deny must not downgrade to guarded/allow.
	strictYAML := []byte(`version: 1
security:
  profile: "strict"
  default_action: "deny"
  allowed_workspace_roots:
    - "` + normA + `"
servers:
  filesystem:
    transport: "stdio"
    trust_on_first_use: false
`)
	mergedStrict, _, err := initgen.MergeManagedPolicyFromServers(strictYAML, discovered, "guarded", projA, true)
	if err != nil {
		t.Fatalf("MergeManagedPolicyFromServers(strict): %v", err)
	}
	strictPath := filepath.Join(t.TempDir(), "strict.yaml")
	if err := os.WriteFile(strictPath, []byte(mergedStrict), 0o600); err != nil {
		t.Fatal(err)
	}
	strictCfg, err := config.Load(strictPath)
	if err != nil {
		t.Fatalf("config.Load(mergedStrict): %v", err)
	}
	if strictCfg.EffectiveProfile() != "strict" || strictCfg.Security.DefaultAction != config.DefaultActionDeny {
		t.Fatalf("strict/deny downgraded! profile=%q default_action=%q", strictCfg.EffectiveProfile(), strictCfg.Security.DefaultAction)
	}
}
