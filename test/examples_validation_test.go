package m0_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/policy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/testutil"
	"gopkg.in/yaml.v3"
)

func TestExamplesValidation(t *testing.T) {
	root, err := testutil.FindRepoRoot()
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}

	examplesDir := filepath.Join(root, "examples")
	matches, err := filepath.Glob(filepath.Join(examplesDir, "*.yaml"))
	if err != nil {
		t.Fatalf("glob examples/*.yaml: %v", err)
	}
	sort.Strings(matches)

	required := map[string]bool{
		"filesystem-quickstart.yaml":  false,
		"git-and-filesystem.yaml":     false,
		"github-streamable-http.yaml": false,
		"observe-and-converge.yaml":   false,
	}

	if len(matches) == 0 {
		t.Fatalf("no YAML files found in %s", examplesDir)
	}

	loaded := make(map[string]*policy.Engine, len(matches))
	configs := make(map[string]*config.Config, len(matches))

	for _, path := range matches {
		base := filepath.Base(path)
		if _, ok := required[base]; ok {
			required[base] = true
		}

		t.Run(base, func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			// Strict YAML decode check: fail if any unknown/typo key drifts from config.Config schema.
			var strictCfg config.Config
			dec := yaml.NewDecoder(bytes.NewReader(raw))
			dec.KnownFields(true)
			if err := dec.Decode(&strictCfg); err != nil {
				t.Fatalf("strict YAML schema check failed for %s: %v", base, err)
			}

			cfg, err := config.Load(path)
			if err != nil {
				t.Fatalf("config.Load(%s) failed: %v", base, err)
			}
			if len(cfg.Servers) == 0 {
				t.Fatalf("%s defines zero servers", base)
			}
			if cfg.Security.DefaultAction != config.DefaultActionDeny {
				t.Fatalf("%s must keep security.default_action=%q, got %q", base, config.DefaultActionDeny, cfg.Security.DefaultAction)
			}

			eng, err := policy.NewEngine(cfg)
			if err != nil {
				t.Fatalf("policy.NewEngine(%s) failed: %v", base, err)
			}
			loaded[base] = eng
			configs[base] = cfg
		})
	}

	for name, seen := range required {
		if !seen {
			t.Fatalf("expected required example file examples/%s was not found", name)
		}
	}

	// Verify key example semantics & CEL runtime behavior so examples stay functionally accurate.
	t.Run("CELAndSemantics", func(t *testing.T) {
		ctx := context.Background()

		// 1. filesystem-quickstart.yaml: write_file requires HITL, blocks .. and .env
		fsEng := loaded["filesystem-quickstart.yaml"]
		res, err := fsEng.EvaluateToolCall(ctx, "filesystem", "write_file", json.RawMessage(`{"path":"/path/to/workspace/app.go","content":"ok"}`))
		if err != nil || !res.Allowed || !res.RequireHITL {
			t.Fatalf("filesystem-quickstart write_file valid call: res=%+v err=%v", res, err)
		}
		if _, err := fsEng.EvaluateToolCall(ctx, "filesystem", "write_file", json.RawMessage(`{"path":"/path/to/workspace/.env"}`)); err == nil {
			t.Fatalf("filesystem-quickstart write_file should deny .env via CEL")
		}
		if _, err := fsEng.EvaluateToolCall(ctx, "filesystem", "write_file", json.RawMessage(`{"path":"/path/to/workspace/../secret.txt"}`)); err == nil {
			t.Fatalf("filesystem-quickstart write_file should deny .. via CEL")
		}

		// 2. git-and-filesystem.yaml: git_push requires HITL, blocks force=true
		gitEng := loaded["git-and-filesystem.yaml"]
		res, err = gitEng.EvaluateToolCall(ctx, "git", "git_push", json.RawMessage(`{"repo_path":"/path/to/workspace","remote":"origin","branch":"main"}`))
		if err != nil || !res.Allowed || !res.RequireHITL {
			t.Fatalf("git-and-filesystem git_push valid call: res=%+v err=%v", res, err)
		}
		if _, err := gitEng.EvaluateToolCall(ctx, "git", "git_push", json.RawMessage(`{"repo_path":"/path/to/workspace","force":true}`)); err == nil {
			t.Fatalf("git-and-filesystem git_push should deny force=true via CEL")
		}

		// 3. github-streamable-http.yaml: untrusted_source=true, allow_private_upstream=false, forward_client_auth=true (OAuth 401), canonical taint_policy, create_issue_comment HITL & body length guard
		rawGH, err := os.ReadFile(filepath.Join(examplesDir, "github-streamable-http.yaml"))
		if err != nil {
			t.Fatalf("read github-streamable-http.yaml: %v", err)
		}
		if strings.Contains(string(rawGH), "ghp_REPLACE_WITH_YOUR_FINE_GRAINED_PAT") {
			t.Fatalf("github-streamable-http.yaml must not contain static PAT placeholder")
		}
		ghCfg := configs["github-streamable-http.yaml"]
		ghSrv, ok := ghCfg.Servers["github"]
		if !ok || ghSrv.Transport != "streamable-http" || !ghSrv.UntrustedSource || ghSrv.AllowPrivateUpstream || !ghSrv.ForwardClientAuth {
			t.Fatalf("github-streamable-http server flags mismatch: %+v", ghSrv)
		}
		if ghSrv.AuthBearerSecret != "" || len(ghSrv.InjectedSecrets) != 0 {
			t.Fatalf("github-streamable-http should keep PAT injection commented by default, got auth_bearer_secret=%q injected_secrets=%+v", ghSrv.AuthBearerSecret, ghSrv.InjectedSecrets)
		}
		if !slices.Equal(ghCfg.Security.TaintPolicy.BlockTagsWhenTainted, []string{"shell_exec"}) {
			t.Fatalf("github-streamable-http block_tags_when_tainted = %v, want [shell_exec]", ghCfg.Security.TaintPolicy.BlockTagsWhenTainted)
		}
		if !slices.Equal(ghCfg.Security.TaintPolicy.RequireHitlTagsWhenTainted, []string{"write_fs", "git_write", "network_egress", "external_write"}) {
			t.Fatalf("github-streamable-http require_hitl_tags_when_tainted = %v, want [write_fs git_write network_egress external_write]", ghCfg.Security.TaintPolicy.RequireHitlTagsWhenTainted)
		}
		ghEng := loaded["github-streamable-http.yaml"]
		res, err = ghEng.EvaluateToolCall(ctx, "github", "create_issue_comment", json.RawMessage(`{"body":"LGTM"}`))
		if err != nil || !res.Allowed || !res.RequireHITL {
			t.Fatalf("github-streamable-http create_issue_comment valid call: res=%+v err=%v", res, err)
		}
		longBody, _ := json.Marshal(map[string]string{"body": strings.Repeat("a", 8001)})
		if _, err := ghEng.EvaluateToolCall(ctx, "github", "create_issue_comment", longBody); err == nil {
			t.Fatalf("github-streamable-http create_issue_comment should deny body > 8000 chars via CEL")
		}

		// 4. observe-and-converge.yaml: trust_on_first_use=true while preserving HITL & taint policy
		obsCfg := configs["observe-and-converge.yaml"]
		if !obsCfg.Servers["filesystem"].TrustOnFirstUse || !obsCfg.Servers["git"].TrustOnFirstUse {
			t.Fatalf("observe-and-converge should enable trust_on_first_use on starter servers")
		}
		if len(obsCfg.Security.TaintPolicy.BlockTagsWhenTainted) == 0 {
			t.Fatalf("observe-and-converge should preserve taint_policy protections")
		}
	})
}
