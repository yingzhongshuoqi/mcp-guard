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
