package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave1ClassifierHookConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "heuristic_default_valid",
			yaml: `version: 1
security:
  classifier_hook:
    enabled: true
    timeout_ms: 150
`,
		},
		{
			name: "heuristic_explicit_valid",
			yaml: `version: 1
security:
  classifier_hook:
    enabled: true
    mode: heuristic
    timeout_ms: 100
`,
		},
		{
			name: "contextual_explicit_valid",
			yaml: `version: 1
security:
  classifier_hook:
    enabled: true
    mode: contextual
    timeout_ms: 150
`,
		},
		{
			name: "contextual_with_endpoint_rejected",
			yaml: `version: 1
security:
  classifier_hook:
    enabled: true
    mode: contextual
    endpoint: "https://classifier.example.com/classify"
`,
			wantErr: "cannot be combined",
		},
		{
			name: "webhook_with_endpoint_valid",
			yaml: `version: 1
security:
  classifier_hook:
    enabled: true
    mode: webhook
    endpoint: "https://classifier.example.com/classify"
    timeout_ms: 150
`,
		},
		{
			name: "endpoint_without_mode_valid",
			yaml: `version: 1
security:
  classifier_hook:
    enabled: true
    endpoint: "http://classifier.example.com/check"
`,
		},
		{
			name: "invalid_mode_rejected",
			yaml: `version: 1
security:
  classifier_hook:
    enabled: true
    mode: llm
`,
			wantErr: "classifier_hook.mode",
		},
		{
			name: "heuristic_with_endpoint_rejected",
			yaml: `version: 1
security:
  classifier_hook:
    enabled: true
    mode: heuristic
    endpoint: "https://classifier.example.com/classify"
`,
			wantErr: "cannot be combined",
		},
		{
			name: "webhook_enabled_without_endpoint_rejected",
			yaml: `version: 1
security:
  classifier_hook:
    enabled: true
    mode: webhook
`,
			wantErr: "requires non-empty endpoint",
		},
		{
			name: "invalid_endpoint_scheme_rejected",
			yaml: `version: 1
security:
  classifier_hook:
    enabled: true
    mode: webhook
    endpoint: "ftp://classifier.example.com/classify"
`,
			wantErr: "http or https",
		},
		{
			name: "invalid_endpoint_missing_host_rejected",
			yaml: `version: 1
security:
  classifier_hook:
    enabled: true
    mode: webhook
    endpoint: "https:///classify"
`,
			wantErr: "non-empty host",
		},
	}

	dir := t.TempDir()
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatalf("write config %d: %v", i, err)
			}
			cfg, err := Load(p)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg == nil {
				t.Fatal("expected non-nil config")
			}
		})
	}
}

func TestWave1PromptsResourcesAndHTTPAuthConfigValidation(t *testing.T) {
	dir := t.TempDir()

	validYAML := `version: 1
servers:
  gh:
    transport: streamable-http
    upstream_url: "https://api.githubcopilot.com/mcp/"
    auth_bearer_secret: "GITHUB_TOKEN"
    forward_client_auth: true
    upstream_headers:
      X-Custom-Header: "static-val"
      X-Env-Header: "env:CUSTOM_HDR"
    passthrough_env:
      - "HTTP_PROXY"
      - "NPM_CONFIG_CACHE"
    injected_secrets:
      GITHUB_TOKEN: "env:GITHUB_TOKEN"
    allow_resources:
      - uri_prefix: "https://api.githubcopilot.com/"
        risk_level: high
        require_hitl: true
        taint_on_read: ["TAINT_UNTRUSTED_EXTERNAL"]
    allow_prompts:
      - name: "summarize_issue"
        risk_level: medium
        require_hitl: true
        taint_on_read: ["TAINT_PROMPT_CUSTOM"]
`
	validPath := filepath.Join(dir, "valid.yaml")
	if err := os.WriteFile(validPath, []byte(validYAML), 0o600); err != nil {
		t.Fatalf("write valid config: %v", err)
	}
	cfg, err := Load(validPath)
	if err != nil {
		t.Fatalf("Load(valid.yaml) failed: %v", err)
	}
	srv := cfg.Servers["gh"]
	if srv.AuthBearerSecret != "GITHUB_TOKEN" || !srv.ForwardClientAuth {
		t.Fatalf("unexpected HTTP auth fields: %+v", srv)
	}
	if srv.UpstreamHeaders["X-Custom-Header"] != "static-val" || srv.UpstreamHeaders["X-Env-Header"] != "env:CUSTOM_HDR" {
		t.Fatalf("unexpected upstream_headers: %+v", srv.UpstreamHeaders)
	}
	if len(srv.PassthroughEnv) != 2 || srv.PassthroughEnv[0] != "HTTP_PROXY" {
		t.Fatalf("unexpected passthrough_env: %v", srv.PassthroughEnv)
	}
	if len(srv.AllowResources) != 1 || srv.AllowResources[0].RiskLevel != "high" || !srv.AllowResources[0].RequireHitl {
		t.Fatalf("unexpected allow_resources: %+v", srv.AllowResources)
	}
	if len(srv.AllowPrompts) != 1 || srv.AllowPrompts[0].Name != "summarize_issue" || srv.AllowPrompts[0].RiskLevel != "medium" || !srv.AllowPrompts[0].RequireHitl {
		t.Fatalf("unexpected allow_prompts: %+v", srv.AllowPrompts)
	}

	invalidCases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "allow_resources_invalid_risk",
			yaml: `version: 1
servers:
  s1:
    transport: stdio
    allow_resources:
      - uri_prefix: "file:///workspace/"
        risk_level: extreme
`,
			wantErr: "allow_resources[0].risk_level",
		},
		{
			name: "allow_prompts_empty_name",
			yaml: `version: 1
servers:
  s1:
    transport: stdio
    allow_prompts:
      - name: "  "
        risk_level: low
`,
			wantErr: "allow_prompts[0].name",
		},
		{
			name: "allow_prompts_invalid_risk",
			yaml: `version: 1
servers:
  s1:
    transport: stdio
    allow_prompts:
      - name: "p1"
        risk_level: urgent
`,
			wantErr: "allow_prompts[0].risk_level",
		},
		{
			name: "auth_bearer_secret_op_uri_rejected",
			yaml: `version: 1
servers:
  s1:
    transport: streamable-http
    upstream_url: "https://example.com/mcp"
    auth_bearer_secret: "op://AllKeys/item/token"
`,
			wantErr: "auth_bearer_secret must not use op://",
		},
		{
			name: "upstream_headers_op_uri_rejected",
			yaml: `version: 1
servers:
  s1:
    transport: streamable-http
    upstream_url: "https://example.com/mcp"
    upstream_headers:
      X-Api-Key: "op://AllKeys/item/key"
`,
			wantErr: "must not use op://",
		},
		{
			name: "upstream_headers_crlf_in_value_rejected",
			yaml: `version: 1
servers:
  s1:
    transport: streamable-http
    upstream_url: "https://example.com/mcp"
    upstream_headers:
      X-Test: "abc\r\nInjected: 1"
`,
			wantErr: "CR, LF, or NUL",
		},
		{
			name: "upstream_headers_space_in_key_rejected",
			yaml: `version: 1
servers:
  s1:
    transport: streamable-http
    upstream_url: "https://example.com/mcp"
    upstream_headers:
      "Bad Key": "val"
`,
			wantErr: "without whitespace or control",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatalf("write %s: %v", tc.name, err)
			}
			_, err := Load(p)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestM1A_ExtendsInheritanceAndValidation(t *testing.T) {
	rootDir := t.TempDir()
	baseDir := filepath.Join(rootDir, "shared")
	childDir := filepath.Join(rootDir, "projects", "app")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(childDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. 相对路径相对于当前 YAML 文件目录解析，不受进程 CWD 影响。
	otherCWD := t.TempDir()
	origCWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(otherCWD); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origCWD) })

	// base.yaml 含未补全的 streamable-http server（仅合并后才统一 Validate）。
	baseYAML := `version: 1
security:
  profile: guarded
  allowed_workspace_roots:
    - "/workspace/common"
    - "/workspace/app"
servers:
  git:
    transport: stdio
  remote_api:
    transport: streamable-http
`
	basePath := filepath.Join(baseDir, "base.yaml")
	if err := os.WriteFile(basePath, []byte(baseYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	childYAML := `extends: ../../shared/base.yaml
security:
  allowed_workspace_roots:
    - "/workspace/app"
    - "/workspace/extra"
servers:
  remote_api:
    transport: streamable-http
    upstream_url: "https://api.example.com/mcp"
    allowed_upstream_cidrs: ["10.20.0.0/16"]
    allowed_upstream_hosts: ["api.internal"]
    stream_timeout_ms: 45000
`
	childPath := filepath.Join(childDir, "wardcage.yaml")
	if err := os.WriteFile(childPath, []byte(childYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(childPath)
	if err != nil {
		t.Fatalf("Load(child.yaml) with relative extends failed: %v", err)
	}
	if cfg.EffectiveProfile() != "guarded" {
		t.Fatalf("EffectiveProfile = %q, want guarded", cfg.EffectiveProfile())
	}
	wantRoots := []string{"/workspace/common", "/workspace/app", "/workspace/extra"}
	if len(cfg.Security.AllowedWorkspaceRoots) != len(wantRoots) {
		t.Fatalf("AllowedWorkspaceRoots = %v, want %v", cfg.Security.AllowedWorkspaceRoots, wantRoots)
	}
	for i, want := range wantRoots {
		if cfg.Security.AllowedWorkspaceRoots[i] != want {
			t.Fatalf("AllowedWorkspaceRoots[%d] = %q, want %q", i, cfg.Security.AllowedWorkspaceRoots[i], want)
		}
	}
	if _, ok := cfg.Servers["git"]; !ok {
		t.Fatal("expected base server 'git' to be preserved")
	}
	remote, ok := cfg.Servers["remote_api"]
	if !ok || remote.UpstreamURL != "https://api.example.com/mcp" || remote.StreamTimeoutMs != 45000 {
		t.Fatalf("unexpected merged remote_api server: %+v", remote)
	}

	// 2. 支持 ~/ 展开。
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	homeBaseDir := filepath.Join(fakeHome, ".wardcage")
	if err := os.MkdirAll(homeBaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	homeBasePath := filepath.Join(homeBaseDir, "base.yaml")
	if err := os.WriteFile(homeBasePath, []byte("version: 1\nservers:\n  fs:\n    transport: stdio\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tildeChildPath := filepath.Join(rootDir, "tilde.yaml")
	if err := os.WriteFile(tildeChildPath, []byte("extends: ~/.wardcage/base.yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tildeCfg, err := Load(tildeChildPath)
	if err != nil {
		t.Fatalf("Load with ~/ extends failed: %v", err)
	}
	if _, ok := tildeCfg.Servers["fs"]; !ok {
		t.Fatal("expected ~/ extends to inherit 'fs' server")
	}

	// 3. strict / deny 不降级原则。
	strictBasePath := filepath.Join(rootDir, "strict_base.yaml")
	if err := os.WriteFile(strictBasePath, []byte("version: 1\nsecurity:\n  profile: strict\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	downgradeChildPath := filepath.Join(rootDir, "downgrade_child.yaml")
	if err := os.WriteFile(downgradeChildPath, []byte("extends: ./strict_base.yaml\nsecurity:\n  profile: guarded\n  default_action: allow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	strictMerged, err := Load(downgradeChildPath)
	if err != nil {
		t.Fatalf("Load strict+guarded failed: %v", err)
	}
	if strictMerged.Security.Profile != "strict" || strictMerged.Security.DefaultAction != DefaultActionDeny || strictMerged.EffectiveProfile() != "strict" {
		t.Fatalf("strict base must not downgrade: profile=%q default_action=%q effective=%q",
			strictMerged.Security.Profile, strictMerged.Security.DefaultAction, strictMerged.EffectiveProfile())
	}

	denyBasePath := filepath.Join(rootDir, "deny_base.yaml")
	if err := os.WriteFile(denyBasePath, []byte("version: 1\nsecurity:\n  default_action: deny\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	denyChildPath := filepath.Join(rootDir, "deny_child.yaml")
	if err := os.WriteFile(denyChildPath, []byte("extends: ./deny_base.yaml\nsecurity:\n  profile: guarded\n  default_action: allow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	denyMerged, err := Load(denyChildPath)
	if err != nil {
		t.Fatalf("Load deny+guarded failed: %v", err)
	}
	if denyMerged.Security.DefaultAction != DefaultActionDeny || denyMerged.EffectiveProfile() != "strict" {
		t.Fatalf("explicit deny base must not downgrade: profile=%q default_action=%q effective=%q",
			denyMerged.Security.Profile, denyMerged.Security.DefaultAction, denyMerged.EffectiveProfile())
	}

	// 4. 最多 4 层 extends 链，第 5 层报错。
	chainDir := filepath.Join(rootDir, "chain")
	if err := os.MkdirAll(chainDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(chainDir, "l4.yaml"), []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 3; i >= 0; i-- {
		content := "extends: ./l" + string(rune('0'+i+1)) + ".yaml\n"
		if err := os.WriteFile(filepath.Join(chainDir, "l"+string(rune('0'+i))+".yaml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Load(filepath.Join(chainDir, "l0.yaml")); err != nil {
		t.Fatalf("4-hop extends chain should succeed, got: %v", err)
	}
	if err := os.WriteFile(filepath.Join(chainDir, "l5.yaml"), []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(chainDir, "l4.yaml"), []byte("extends: ./l5.yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(chainDir, "l0.yaml")); err == nil || !strings.Contains(err.Error(), "depth limit") {
		t.Fatalf("5-hop extends chain should fail with depth limit error, got: %v", err)
	}

	// 5. 循环引用检测。
	cycA := filepath.Join(rootDir, "cyc_a.yaml")
	cycB := filepath.Join(rootDir, "cyc_b.yaml")
	if err := os.WriteFile(cycA, []byte("extends: ./cyc_b.yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cycB, []byte("extends: ./cyc_a.yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cycA); err == nil || !strings.Contains(err.Error(), "config extends cycle detected") {
		t.Fatalf("expected cycle error, got: %v", err)
	}

	selfCyc := filepath.Join(rootDir, "self.yaml")
	if err := os.WriteFile(selfCyc, []byte("extends: ./self.yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(selfCyc); err == nil || !strings.Contains(err.Error(), "config extends cycle detected") {
		t.Fatalf("expected self-cycle error, got: %v", err)
	}
}

func TestM1A_NewFieldsAndValidation(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid_m1a.yaml")
	validYAML := `version: 1
security:
  taint_policy:
    block_tags_when_tainted: ["shell_exec"]
    hitl_instead_of_block_tags: ["network_egress", "write_fs"]
observability:
  webhook_alerts:
    enabled: true
    endpoint: "https://hooks.example.com/wardcage"
    events: ["KILL_SWITCH", "HITL_REQUIRED"]
servers:
  api:
    transport: streamable-http
    upstream_url: "https://mcp.internal/v1"
    allowed_upstream_cidrs: ["10.20.0.0/16", "127.0.0.1/32"]
    allowed_upstream_hosts: ["mcp.internal", "host.docker.internal"]
    stream_timeout_ms: 60000
    sandbox:
      mode: docker
      low_integrity: false
      memory_limit_mb: 1024
      docker_options:
        image: "alpine:3.20"
        user: "1000:1000"
        auto_pull: true
`
	if err := os.WriteFile(validPath, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(validPath)
	if err != nil {
		t.Fatalf("Load(valid_m1a.yaml) failed: %v", err)
	}
	if len(cfg.Security.TaintPolicy.HitlInsteadOfBlockTags) != 2 {
		t.Fatalf("unexpected HitlInsteadOfBlockTags: %v", cfg.Security.TaintPolicy.HitlInsteadOfBlockTags)
	}
	srv := cfg.Servers["api"]
	if len(srv.AllowedUpstreamCIDRs) != 2 || len(srv.AllowedUpstreamHosts) != 2 || srv.StreamTimeoutMs != 60000 {
		t.Fatalf("unexpected upstream allowlist/stream fields: %+v", srv)
	}
	if srv.Sandbox.LowIntegrity == nil || *srv.Sandbox.LowIntegrity || srv.Sandbox.MemoryLimitMB != 1024 {
		t.Fatalf("unexpected sandbox fields: %+v", srv.Sandbox)
	}
	if srv.Sandbox.DockerOptions.User != "1000:1000" || !srv.Sandbox.DockerOptions.AutoPull {
		t.Fatalf("unexpected docker_options: %+v", srv.Sandbox.DockerOptions)
	}

	invalidCases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "invalid_cidr",
			yaml:    "version: 1\nservers:\n  s:\n    allowed_upstream_cidrs: [\"10.0.0.0/33\"]\n",
			wantErr: "allowed_upstream_cidrs",
		},
		{
			name:    "empty_cidr",
			yaml:    "version: 1\nservers:\n  s:\n    allowed_upstream_cidrs: [\" \"]\n",
			wantErr: "cannot be empty",
		},
		{
			name:    "wildcard_upstream_host",
			yaml:    "version: 1\nservers:\n  s:\n    allowed_upstream_hosts: [\"*.example.com\"]\n",
			wantErr: "wildcard",
		},
		{
			name:    "port_in_upstream_host",
			yaml:    "version: 1\nservers:\n  s:\n    allowed_upstream_hosts: [\"example.com:8080\"]\n",
			wantErr: "port",
		},
		{
			name:    "whitespace_in_upstream_host",
			yaml:    "version: 1\nservers:\n  s:\n    allowed_upstream_hosts: [\"bad host\"]\n",
			wantErr: "whitespace",
		},
		{
			name:    "negative_stream_timeout_ms",
			yaml:    "version: 1\nservers:\n  s:\n    stream_timeout_ms: -1\n",
			wantErr: "stream_timeout_ms",
		},
		{
			name:    "negative_memory_limit_mb",
			yaml:    "version: 1\nservers:\n  s:\n    sandbox:\n      memory_limit_mb: -1\n",
			wantErr: "memory_limit_mb",
		},
		{
			name:    "docker_user_newline",
			yaml:    "version: 1\nservers:\n  s:\n    sandbox:\n      docker_options:\n        user: \"1000:1000\\n--privileged\"\n",
			wantErr: "docker_options.user",
		},
		{
			name:    "docker_user_whitespace",
			yaml:    "version: 1\nservers:\n  s:\n    sandbox:\n      docker_options:\n        user: \"1000 1000\"\n",
			wantErr: "docker_options.user",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(p)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}
