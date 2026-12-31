package config

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Version != 1 {
		t.Fatalf("expected Version=1, got %d", cfg.Version)
	}
	if cfg.Daemon.Listen != "127.0.0.1:8787" {
		t.Fatalf("unexpected Daemon.Listen: %q", cfg.Daemon.Listen)
	}
	if !cfg.Daemon.StrictDaemon {
		t.Fatal("expected Daemon.StrictDaemon=true by default")
	}
	if cfg.Daemon.WriteTokenFile {
		t.Fatal("expected Daemon.WriteTokenFile=false by default")
	}
	if cfg.Daemon.HitlTimeoutSec != 60 {
		t.Fatalf("expected HitlTimeoutSec=60, got %d", cfg.Daemon.HitlTimeoutSec)
	}
	if len(cfg.Daemon.AllowedOrigins) != 0 {
		t.Fatalf("expected empty default AllowedOrigins, got %v", cfg.Daemon.AllowedOrigins)
	}
	if cfg.Security.DefaultAction != "deny" {
		t.Fatalf("expected DefaultAction=deny, got %q", cfg.Security.DefaultAction)
	}
	if cfg.Security.MaxFrameBytes != 4194304 {
		t.Fatalf("expected MaxFrameBytes=4194304, got %d", cfg.Security.MaxFrameBytes)
	}
	if cfg.Security.MaxResponseBytes != 1048576 {
		t.Fatalf("expected MaxResponseBytes=1048576, got %d", cfg.Security.MaxResponseBytes)
	}
	if cfg.Security.MaxJSONDepth != 64 {
		t.Fatalf("expected MaxJSONDepth=64, got %d", cfg.Security.MaxJSONDepth)
	}
	if !cfg.Security.NamespacePrefix {
		t.Fatal("expected NamespacePrefix=true by default")
	}
	if cfg.Security.ClassifierHook.Enabled {
		t.Fatal("expected ClassifierHook.Enabled=false by default")
	}
	if cfg.Security.ClassifierHook.TimeoutMs != 150 {
		t.Fatalf("expected ClassifierHook.TimeoutMs=150, got %d", cfg.Security.ClassifierHook.TimeoutMs)
	}
	if cfg.Observability.SQLitePath != "~/.wardcage/ledger.db" {
		t.Fatalf("unexpected SQLitePath: %q", cfg.Observability.SQLitePath)
	}
	if cfg.Observability.SQLiteSynchronous != "NORMAL" {
		t.Fatalf("unexpected SQLiteSynchronous: %q", cfg.Observability.SQLiteSynchronous)
	}
	if cfg.Observability.AuditLowRiskFlushMs != 10 {
		t.Fatalf("expected AuditLowRiskFlushMs=10, got %d", cfg.Observability.AuditLowRiskFlushMs)
	}
	if cfg.Observability.OtelRingBufferBytes != 4194304 {
		t.Fatalf("expected OtelRingBufferBytes=4194304, got %d", cfg.Observability.OtelRingBufferBytes)
	}
	if cfg.Servers == nil {
		t.Fatal("expected non-nil Servers map")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig should validate cleanly, got: %v", err)
	}
}

func TestLoadBooleanDefaultsAndExplicitFalse(t *testing.T) {
	dir := t.TempDir()

	omittedPath := filepath.Join(dir, "omitted.yaml")
	if err := os.WriteFile(omittedPath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgOmitted, err := Load(omittedPath)
	if err != nil {
		t.Fatalf("Load omitted.yaml failed: %v", err)
	}
	if !cfgOmitted.Daemon.StrictDaemon {
		t.Fatal("expected omitted strict_daemon to default to true")
	}
	if !cfgOmitted.Security.NamespacePrefix {
		t.Fatal("expected omitted namespace_prefix to default to true")
	}

	explicitFalsePath := filepath.Join(dir, "explicit_false.yaml")
	yamlFalse := `version: 1
daemon:
  strict_daemon: false
security:
  namespace_prefix: false
`
	if err := os.WriteFile(explicitFalsePath, []byte(yamlFalse), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgFalse, err := Load(explicitFalsePath)
	if err != nil {
		t.Fatalf("Load explicit_false.yaml failed: %v", err)
	}
	if cfgFalse.Daemon.StrictDaemon {
		t.Fatal("expected explicit strict_daemon: false to override default true")
	}
	if cfgFalse.Security.NamespacePrefix {
		t.Fatal("expected explicit namespace_prefix: false to override default true")
	}
}

func TestLoadFullSchemaRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "wardcage.yaml")
	fullYAML := `version: 1
daemon:
  listen: "127.0.0.1:9988"
  strict_daemon: false
  write_token_file: true
  hitl_timeout_sec: 120
  allowed_origins:
    - "http://127.0.0.1:9988"
    - "http://localhost:9988"
    - "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
  state_dir: "/tmp/custom-state"

security:
  default_action: deny
  max_frame_bytes: 2097152
  max_response_bytes: 524288
  max_json_depth: 32
  namespace_prefix: false
  allowed_workspace_roots:
    - "/workspace/project"
  classifier_hook:
    enabled: true
    timeout_ms: 200
  taint_policy:
    block_tags_when_tainted:
      - "shell_exec"
    require_hitl_tags_when_tainted:
      - "network_egress"
      - "write_fs"

observability:
  sqlite_path: "/var/lib/wardcage/ledger.db"
  sqlite_synchronous: "FULL"
  audit_low_risk_flush_ms: 25
  otel_endpoint: "http://127.0.0.1:4318/v1/traces"
  otel_ring_buffer_bytes: 8388608

servers:
  filesystem:
    trust_on_first_use: true
    reverse_requests:
      sampling: deny
      elicitation: hitl
    sandbox:
      mode: os
      docker_options:
        image: "alpine:3.20"
        network: "none"
        read_only_root: true
        read_only: true
        memory_mb: 256
        memory: "256m"
        pids_limit: 64
    allow_tools:
      - name: "read_file"
        risk_level: "low"
        tags: ["sensitive_read"]
        require_hitl: false
        path_arg_fields: ["path"]
        path_prefixes: ["/workspace/project"]
        cel_condition: "!args.path.contains('.env')"
    allow_resources:
      - uri_prefix: "file:///workspace/project/"
        taint_on_read: ["TAINT_SENSITIVE_READ"]

  github:
    transport: streamable-http
    upstream_url: "https://api.githubcopilot.com/mcp/"
    allow_private_upstream: false
    trust_on_first_use: false
    timeout_ms: 10000
    untrusted_source: true
    reverse_requests:
      sampling: deny
      elicitation: deny
    sandbox:
      mode: none
    injected_secrets:
      GITHUB_TOKEN: "env:MCP_SECRET_GITHUB_TOKEN"
    allow_tools:
      - name: "get_issue"
        risk_level: "low"
        tags: ["untrusted_read"]
`
	if err := os.WriteFile(cfgPath, []byte(fullYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load fullYAML failed: %v", err)
	}

	if cfg.Daemon.Listen != "127.0.0.1:9988" || cfg.Daemon.StrictDaemon || !cfg.Daemon.WriteTokenFile || cfg.Daemon.HitlTimeoutSec != 120 {
		t.Fatalf("unexpected daemon config: %+v", cfg.Daemon)
	}
	if cfg.Daemon.StateDir != "/tmp/custom-state" || len(cfg.Daemon.AllowedOrigins) != 3 {
		t.Fatalf("unexpected daemon state_dir or origins: %+v", cfg.Daemon)
	}
	if cfg.Security.MaxFrameBytes != 2097152 || cfg.Security.MaxResponseBytes != 524288 || cfg.Security.MaxJSONDepth != 32 || cfg.Security.NamespacePrefix {
		t.Fatalf("unexpected security config: %+v", cfg.Security)
	}
	if !cfg.Security.ClassifierHook.Enabled || cfg.Security.ClassifierHook.TimeoutMs != 200 {
		t.Fatalf("unexpected classifier_hook: %+v", cfg.Security.ClassifierHook)
	}
	if len(cfg.Security.TaintPolicy.BlockTagsWhenTainted) != 1 || len(cfg.Security.TaintPolicy.RequireHitlTagsWhenTainted) != 2 {
		t.Fatalf("unexpected taint_policy: %+v", cfg.Security.TaintPolicy)
	}
	if cfg.Observability.SQLiteSynchronous != "FULL" || cfg.Observability.AuditLowRiskFlushMs != 25 || cfg.Observability.OtelRingBufferBytes != 8388608 {
		t.Fatalf("unexpected observability config: %+v", cfg.Observability)
	}

	fsSrv, ok := cfg.Servers["filesystem"]
	if !ok {
		t.Fatal("missing filesystem server")
	}
	if fsSrv.Transport != "stdio" {
		t.Fatalf("expected omitted transport to default to stdio, got %q", fsSrv.Transport)
	}
	if fsSrv.TimeoutMs != 5000 {
		t.Fatalf("expected omitted timeout_ms to default to 5000, got %d", fsSrv.TimeoutMs)
	}
	if !fsSrv.TrustOnFirstUse || fsSrv.ReverseRequests.Elicitation != "hitl" || fsSrv.Sandbox.Mode != "os" {
		t.Fatalf("unexpected filesystem server fields: %+v", fsSrv)
	}
	if fsSrv.Sandbox.DockerOptions.Image != "alpine:3.20" || !fsSrv.Sandbox.DockerOptions.ReadOnlyRoot || !fsSrv.Sandbox.DockerOptions.ReadOnly || fsSrv.Sandbox.DockerOptions.Memory != "256m" || fsSrv.Sandbox.DockerOptions.PidsLimit != 64 {
		t.Fatalf("unexpected docker_options: %+v", fsSrv.Sandbox.DockerOptions)
	}
	if len(fsSrv.AllowTools) != 1 || fsSrv.AllowTools[0].CelCondition == "" || len(fsSrv.AllowResources) != 1 {
		t.Fatalf("unexpected allow_tools/allow_resources: %+v", fsSrv)
	}

	ghSrv, ok := cfg.Servers["github"]
	if !ok {
		t.Fatal("missing github server")
	}
	if ghSrv.Transport != "streamable-http" || ghSrv.TimeoutMs != 10000 || !ghSrv.UntrustedSource {
		t.Fatalf("unexpected github server fields: %+v", ghSrv)
	}
	if ghSrv.InjectedSecrets["GITHUB_TOKEN"] != "env:MCP_SECRET_GITHUB_TOKEN" {
		t.Fatalf("unexpected injected_secrets: %+v", ghSrv.InjectedSecrets)
	}
}

func TestLoadValidationErrors(t *testing.T) {
	if _, err := Load(""); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "does-not-exist.yaml")); err == nil {
		t.Fatal("expected error for missing file")
	}

	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "invalid yaml",
			yaml: "version: [not-an-int",
		},
		{
			name: "bad version",
			yaml: "version: 2\n",
		},
		{
			name: "bad default_action",
			yaml: "version: 1\nsecurity:\n  default_action: prompt\n",
		},
		{
			name: "zero max_frame_bytes",
			yaml: "version: 1\nsecurity:\n  max_frame_bytes: 0\n",
		},
		{
			name: "negative max_response_bytes",
			yaml: "version: 1\nsecurity:\n  max_response_bytes: -1\n",
		},
		{
			name: "zero max_json_depth",
			yaml: "version: 1\nsecurity:\n  max_json_depth: 0\n",
		},
		{
			name: "bad allowed_origin",
			yaml: "version: 1\ndaemon:\n  allowed_origins:\n    - \"*\"\n",
		},
		{
			name: "bad server transport",
			yaml: "version: 1\nservers:\n  s1:\n    transport: websocket\n",
		},
		{
			name: "streamable-http missing upstream_url",
			yaml: "version: 1\nservers:\n  s1:\n    transport: streamable-http\n",
		},
		{
			name: "streamable-http invalid scheme",
			yaml: "version: 1\nservers:\n  s1:\n    transport: streamable-http\n    upstream_url: ftp://example.com/mcp\n",
		},
		{
			name: "negative timeout_ms",
			yaml: "version: 1\nservers:\n  s1:\n    timeout_ms: -5\n",
		},
		{
			name: "bad reverse_requests sampling",
			yaml: "version: 1\nservers:\n  s1:\n    reverse_requests:\n      sampling: allow\n",
		},
		{
			name: "bad reverse_requests elicitation",
			yaml: "version: 1\nservers:\n  s1:\n    reverse_requests:\n      elicitation: prompt\n",
		},
		{
			name: "bad sandbox mode",
			yaml: "version: 1\nservers:\n  s1:\n    sandbox:\n      mode: vm\n",
		},
	}

	dir := t.TempDir()
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatalf("case %d write failed: %v", i, err)
			}
			if _, err := Load(p); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestValidateOriginEntry(t *testing.T) {
	valid := []string{
		"http://127.0.0.1:8787",
		"http://localhost:8787",
		"http://127.0.0.1",
		"https://localhost:8443",
		"http://[::1]:8787",
		"https://console.example.com",
		"chrome-extension://abcdefghijklmnopabcdefghijklmnop",
		"chrome-extension://ext_id-123",
	}
	for _, origin := range valid {
		if err := ValidateOriginEntry(origin); err != nil {
			t.Errorf("expected origin %q to be valid, got error: %v", origin, err)
		}
	}

	invalid := []string{
		"",
		" ",
		" http://127.0.0.1:8787",
		"null",
		"NULL",
		"*",
		"http://*",
		"http://*.127.0.0.1:8787",
		"http://*.localhost:8787",
		"https://*.example.com",
		"http://127.0.0.1:8787/",
		"http://127.0.0.1:8787/mcp",
		"http://127.0.0.1:8787?foo=bar",
		"http://127.0.0.1:8787#frag",
		"http://user:pass@127.0.0.1:8787",
		"http://127.0.0.1:",
		"http://127.0.0.1:99999",
		"http://127.0.0.1:0",
		"ftp://127.0.0.1:8787",
		"javascript:alert(1)",
		"127.0.0.1:8787",
		"chrome-extension://",
		"chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html",
		"chrome-extension://abcdefghijklmnopabcdefghijklmnop:8080",
		"chrome-extension://abcdefghijklmnopabcdefghijklmnop?x=1",
		"chrome-extension://user@abcdefghijklmnopabcdefghijklmnop",
	}
	for _, origin := range invalid {
		if err := ValidateOriginEntry(origin); err == nil {
			t.Errorf("expected origin %q to be invalid, got nil error", origin)
		}
	}
}

func TestResolveStateDirPrecedence(t *testing.T) {
	homeDir := t.TempDir()
	envDir := filepath.Join(t.TempDir(), "from-env")
	legacyEnvDir := filepath.Join(t.TempDir(), "from-legacy-env")
	overrideDir := filepath.Join(t.TempDir(), "from-flag")

	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv(EnvStateDir, envDir)
	t.Setenv(LegacyEnvStateDir, legacyEnvDir)

	got, err := ResolveStateDir(overrideDir)
	if err != nil {
		t.Fatalf("ResolveStateDir override failed: %v", err)
	}
	if got != filepath.Clean(overrideDir) {
		t.Fatalf("expected override %q, got %q", filepath.Clean(overrideDir), got)
	}

	got, err = ResolveStateDir("")
	if err != nil {
		t.Fatalf("ResolveStateDir env failed: %v", err)
	}
	if got != filepath.Clean(envDir) {
		t.Fatalf("expected env dir %q, got %q", filepath.Clean(envDir), got)
	}

	t.Setenv(EnvStateDir, "")
	got, err = ResolveStateDir("")
	if err != nil {
		t.Fatalf("ResolveStateDir legacy env fallback failed: %v", err)
	}
	if got != filepath.Clean(legacyEnvDir) {
		t.Fatalf("expected legacy env dir %q, got %q", filepath.Clean(legacyEnvDir), got)
	}

	t.Setenv(LegacyEnvStateDir, "")
	got, usedLegacy, hint, err := ResolveStateDirWithCompat("")
	if err != nil {
		t.Fatalf("ResolveStateDirWithCompat home fallback failed: %v", err)
	}
	wantHome := filepath.Join(homeDir, ".wardcage")
	if got != wantHome || usedLegacy || hint != "" {
		t.Fatalf("expected (%q, false, \"\"), got (%q, %v, %q)", wantHome, got, usedLegacy, hint)
	}

	// Legacy ~/.mcp-guard dir fallback when ~/.wardcage does not exist.
	legacyHomeDir := filepath.Join(homeDir, ".mcp-guard")
	if err := os.MkdirAll(legacyHomeDir, 0o700); err != nil {
		t.Fatalf("mkdir legacyHomeDir: %v", err)
	}
	got, usedLegacy, hint, err = ResolveStateDirWithCompat("")
	if err != nil {
		t.Fatalf("ResolveStateDirWithCompat legacy dir fallback failed: %v", err)
	}
	if got != legacyHomeDir || !usedLegacy || hint == "" {
		t.Fatalf("expected (%q, true, non-empty hint), got (%q, %v, %q)", legacyHomeDir, got, usedLegacy, hint)
	}

	// Once ~/.wardcage exists, primary dir wins with no legacy hint.
	if err := os.MkdirAll(wantHome, 0o700); err != nil {
		t.Fatalf("mkdir wantHome: %v", err)
	}
	got, usedLegacy, hint, err = ResolveStateDirWithCompat("")
	if err != nil {
		t.Fatalf("ResolveStateDirWithCompat primary dir failed: %v", err)
	}
	if got != wantHome || usedLegacy || hint != "" {
		t.Fatalf("expected (%q, false, \"\"), got (%q, %v, %q)", wantHome, got, usedLegacy, hint)
	}
}

func TestConfigM1SchemaOverridesValidationAndSQLitePath(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "m1.yaml")
	yamlContent := `version: 1
observability:
  sqlite_synchronous: "full"
servers:
  fs:
    allow_tools:
      - name: "read_file"
        risk_level: "medium"
        schema_overrides:
          type: "object"
          additionalProperties: false
          properties:
            path:
              type: "string"
              minLength: 1
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load m1.yaml failed: %v", err)
	}
	if cfg.Observability.SQLiteSynchronous != "FULL" {
		t.Fatalf("expected normalized SQLiteSynchronous=FULL, got %q", cfg.Observability.SQLiteSynchronous)
	}
	fsTools := cfg.Servers["fs"].AllowTools
	if len(fsTools) != 1 || fsTools[0].SchemaOverrides == nil {
		t.Fatalf("expected SchemaOverrides parsed, got %+v", fsTools)
	}
	if fsTools[0].SchemaOverrides["additionalProperties"] != false {
		t.Fatalf("unexpected SchemaOverrides: %+v", fsTools[0].SchemaOverrides)
	}

	// Validation rejections for M1 fields.
	badCases := []struct {
		name string
		yaml string
	}{
		{
			name: "empty allow_tool name",
			yaml: "version: 1\nservers:\n  fs:\n    allow_tools:\n      - name: \"  \"\n        risk_level: low\n",
		},
		{
			name: "invalid risk_level",
			yaml: "version: 1\nservers:\n  fs:\n    allow_tools:\n      - name: read_file\n        risk_level: extreme\n",
		},
		{
			name: "invalid sqlite_synchronous",
			yaml: "version: 1\nobservability:\n  sqlite_synchronous: OFF\n",
		},
		{
			name: "negative classifier timeout_ms",
			yaml: "version: 1\nsecurity:\n  classifier_hook:\n    enabled: true\n    timeout_ms: -1\n",
		},
		{
			name: "negative audit_low_risk_flush_ms",
			yaml: "version: 1\nobservability:\n  audit_low_risk_flush_ms: -5\n",
		},
		{
			name: "negative otel_ring_buffer_bytes",
			yaml: "version: 1\nobservability:\n  otel_ring_buffer_bytes: -1\n",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(p); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	if MaxOtelRingBufferBytes != 8388608 {
		t.Fatalf("expected MaxOtelRingBufferBytes=8388608, got %d", MaxOtelRingBufferBytes)
	}
	zeroCfg := DefaultConfig()
	zeroCfg.Security.ClassifierHook.TimeoutMs = 0
	zeroCfg.Observability.AuditLowRiskFlushMs = 0
	zeroCfg.Observability.OtelRingBufferBytes = 0
	if err := zeroCfg.Validate(); err != nil {
		t.Fatalf("expected zero timeout/flush/ring buffer values to remain valid for defaults: %v", err)
	}

	// ResolveSQLitePath behavior.
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv(EnvStateDir, "")
	t.Setenv(LegacyEnvStateDir, "")

	stateDir := filepath.Join(dir, "state")
	defCfg := DefaultConfig()
	got, err := ResolveSQLitePath(defCfg, stateDir)
	if err != nil {
		t.Fatalf("ResolveSQLitePath default+stateDir: %v", err)
	}
	want := filepath.Join(stateDir, "ledger.db")
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	// Custom tilde path expands against home even when stateDir is set.
	defCfg.Observability.SQLitePath = "~/custom/pins.db"
	got, err = ResolveSQLitePath(defCfg, stateDir)
	if err != nil {
		t.Fatalf("ResolveSQLitePath tilde: %v", err)
	}
	wantCustom := filepath.Join(fakeHome, "custom", "pins.db")
	if got != wantCustom {
		t.Fatalf("got %q, want %q", got, wantCustom)
	}

	// Default config with empty stateDir expands ~/.wardcage/ledger.db.
	got, err = ResolveSQLitePath(nil, "")
	if err != nil {
		t.Fatalf("ResolveSQLitePath nil+empty: %v", err)
	}
	wantFallback := filepath.Join(fakeHome, ".wardcage", "ledger.db")
	if got != wantFallback {
		t.Fatalf("got %q, want %q", got, wantFallback)
	}
}

type stubResolver struct {
	addrs []netip.Addr
	err   error
}

func (r stubResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return r.addrs, r.err
}

func TestPhase2B_ProtocolSSRFValidation(t *testing.T) {
	blockedIPs := []string{
		"0.0.0.0",
		"0.1.2.3",
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"100.100.100.200",
		"100.127.255.254",
		"192.0.0.1",
		"198.18.0.1",
		"198.19.255.254",
		"224.0.0.1",
		"::1",
		"::",
		"fe80::1",
		"fc00::1",
		"::ffff:127.0.0.1",
		"::ffff:100.100.100.200",
		"64:ff9b::127.0.0.1",
		"64:ff9b::7f00:1",
		"64:ff9b::100.100.100.200",
		"64:ff9b:1::1",
	}
	for _, raw := range blockedIPs {
		addr := netip.MustParseAddr(raw)
		if !protocol.IsBlockedSSRFIP(addr) {
			t.Fatalf("expected IsBlockedSSRFIP(%q) == true", raw)
		}
		if ip := net.ParseIP(raw); ip != nil && !protocol.IsBlockedSSRFNetIP(ip) {
			t.Fatalf("expected IsBlockedSSRFNetIP(%q) == true", raw)
		}
	}

	allowedIPs := []string{
		"93.184.216.34",
		"1.1.1.1",
		"100.63.255.254",
		"100.128.0.1",
		"198.17.255.254",
		"198.20.0.1",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, raw := range allowedIPs {
		addr := netip.MustParseAddr(raw)
		if protocol.IsBlockedSSRFIP(addr) {
			t.Fatalf("expected IsBlockedSSRFIP(%q) == false", raw)
		}
	}

	blockedURLs := []string{
		"http://localhost/admin",
		"http://LOCALHOST./admin",
		"https://sub.localhost/api",
		"http://100.100.100.200/latest/meta-data/",
		"http://198.18.0.1/",
		"http://192.0.0.1/",
		"http://[64:ff9b::127.0.0.1]/",
		"http://[64:ff9b:1::1]/",
		"http://[::ffff:100.64.0.1]/",
		"http://2130706433/",
		"http://0x7f000001/",
		"http://0177.0.0.1/",
		"http://127.1/",
		"ftp://93.184.216.34/file",
	}
	ctx := context.Background()
	for _, u := range blockedURLs {
		if _, err := protocol.ValidateSSRFURL(ctx, u, false); !protocol.IsSSRFError(err) {
			t.Fatalf("expected SSRF error for %q, got %v", u, err)
		}
	}

	// DNS resolution blocking (mocked resolver) without touching live network.
	if _, err := protocol.ValidateSSRFURL(ctx, "https://rebind.example.com/hook", false, stubResolver{
		addrs: []netip.Addr{netip.MustParseAddr("100.64.0.5")},
	}); !protocol.IsSSRFError(err) {
		t.Fatalf("expected SSRF error when DNS resolves to CGNAT, got %v", err)
	}
	if _, err := protocol.ValidateSSRFURL(ctx, "https://public.example.com./v1", false, stubResolver{
		addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34")},
	}); err != nil {
		t.Fatalf("expected public DNS resolution to succeed, got %v", err)
	}
	if _, err := protocol.ValidateSSRFURL(ctx, "http://127.0.0.1:8080/mcp", true); err != nil {
		t.Fatalf("expected allowPrivate=true to permit loopback, got %v", err)
	}
}

func TestPhase2B_GuardedProfileNamespaceAutoAndServerHelpers(t *testing.T) {
	dir := t.TempDir()

	// 1. NewGuardedDefaultConfig validates cleanly and round-trips namespace_prefix: auto.
	gcfg := NewGuardedDefaultConfig()
	if err := gcfg.Validate(); err != nil {
		t.Fatalf("NewGuardedDefaultConfig.Validate: %v", err)
	}
	if gcfg.EffectiveProfile() != "guarded" {
		t.Fatalf("EffectiveProfile = %q, want guarded", gcfg.EffectiveProfile())
	}
	if gcfg.Security.ShouldPrefixNamespace(false) {
		t.Fatal("guarded single-server should not prefix namespace")
	}
	if !gcfg.Security.ShouldPrefixNamespace(true) {
		t.Fatal("guarded multi-server should prefix namespace")
	}
	if !gcfg.EffectiveTrustOnFirstUse(ServerConfig{}) {
		t.Fatal("guarded should default TOFU to true")
	}
	if !gcfg.EffectiveAllowIntraWorkspaceSymlinks() {
		t.Fatal("guarded should default allow_intra_workspace_symlinks to true")
	}
	if !gcfg.Security.ClassifierHook.Enabled || gcfg.Security.ClassifierHook.Mode != "contextual" {
		t.Fatalf("unexpected guarded classifier hook: %+v", gcfg.Security.ClassifierHook)
	}

	marshaled, err := yaml.Marshal(gcfg)
	if err != nil {
		t.Fatalf("yaml.Marshal guarded config: %v", err)
	}
	if !strings.Contains(string(marshaled), "namespace_prefix: auto") {
		t.Fatalf("expected namespace_prefix: auto in marshaled YAML:\n%s", marshaled)
	}

	// 2. Load YAML with profile: guarded applies defaults and respects explicit overrides.
	guardedPath := filepath.Join(dir, "guarded.yaml")
	guardedYAML := `version: 1
daemon:
  idle_timeout_sec: 900
  auto_open_ui_on_hitl: false
  hitl_no_sub_fail_fast_ms: 1000
security:
  profile: guarded
  taint_policy:
    ttl_sec: 300
servers:
  github:
    transport: streamable-http
    upstream_url: "https://api.githubcopilot.com/mcp/"
  internal-gh-mirror:
    transport: streamable-http
    upstream_url: "https://git.corp.local/mcp"
    untrusted_source: false
  filesystem:
    transport: stdio
    workspace_root: "/workspace/app"
    trust_on_first_use: false
    client_env_allowlist: ["NODE_EXTRA_CA_CERTS"]
    allow_tools:
      - name: "read_file"
        risk_level: "low"
        field_roles:
          path: "GENERIC"
        suppress_rules: ["BACKTICK_CMD"]
        optional_path_arg_fields: ["cwd"]
`
	if err := os.WriteFile(guardedPath, []byte(guardedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(guardedPath)
	if err != nil {
		t.Fatalf("Load guarded.yaml: %v", err)
	}
	if loaded.Security.DefaultAction != DefaultActionAllow {
		t.Fatalf("expected DefaultAction=allow under guarded, got %q", loaded.Security.DefaultAction)
	}
	if !loaded.Security.AutoWorkspaceFromArgs {
		t.Fatal("expected AutoWorkspaceFromArgs=true under guarded")
	}
	if loaded.Security.NamespacePrefixMode != "auto" || loaded.Security.ShouldPrefixNamespace(false) || !loaded.Security.ShouldPrefixNamespace(true) {
		t.Fatalf("unexpected namespace_prefix auto resolution: %+v", loaded.Security)
	}
	if loaded.Security.ClassifierHook.Mode != "contextual" || !loaded.Security.ClassifierHook.Enabled {
		t.Fatalf("expected contextual classifier hook default, got %+v", loaded.Security.ClassifierHook)
	}
	if loaded.Security.TaintPolicy.TTLSec != 300 || loaded.Daemon.IdleTimeoutSec != 900 || loaded.Daemon.HitlNoSubFailFastMs != 1000 {
		t.Fatalf("unexpected phase2b numeric fields: %+v / %+v", loaded.Daemon, loaded.Security.TaintPolicy)
	}
	if loaded.Daemon.AutoOpenUIOnHITL == nil || *loaded.Daemon.AutoOpenUIOnHITL {
		t.Fatalf("expected auto_open_ui_on_hitl=false, got %v", loaded.Daemon.AutoOpenUIOnHITL)
	}

	// Known untrusted external server auto-sets untrusted_source=true unless explicitly set false.
	if !loaded.Servers["github"].UntrustedSource {
		t.Fatal("expected github server to auto-enable untrusted_source under guarded")
	}
	if loaded.Servers["internal-gh-mirror"].UntrustedSource || !loaded.Servers["internal-gh-mirror"].UntrustedSourceSet {
		t.Fatalf("expected explicit untrusted_source: false to be preserved, got %+v", loaded.Servers["internal-gh-mirror"])
	}
	if loaded.EffectiveTrustOnFirstUse(loaded.Servers["filesystem"]) {
		t.Fatal("expected explicit server trust_on_first_use: false to override guarded global default")
	}
	if !loaded.EffectiveTrustOnFirstUse(loaded.Servers["github"]) {
		t.Fatal("expected omitted server trust_on_first_use to inherit guarded true")
	}
	fsTool := loaded.Servers["filesystem"].AllowTools[0]
	if fsTool.FieldRoles["path"] != "GENERIC" || len(fsTool.SuppressRules) != 1 || len(fsTool.OptionalPathArgFields) != 1 {
		t.Fatalf("unexpected AllowToolConfig Phase 2B fields: %+v", fsTool)
	}
	if loaded.Servers["filesystem"].WorkspaceRoot != "/workspace/app" || len(loaded.Servers["filesystem"].ClientEnvAllowlist) != 1 {
		t.Fatalf("unexpected ServerConfig Phase 2B fields: %+v", loaded.Servers["filesystem"])
	}

	// 3. Namespace mode variants & validation errors.
	for _, tc := range []struct {
		yamlVal   string
		single    bool
		multi     bool
	}{
		{`auto`, false, true},
		{`true`, true, true},
		{`"always"`, true, true},
		{`false`, false, false},
		{`"never"`, false, false},
	} {
		p := filepath.Join(dir, "ns_"+strings.Trim(tc.yamlVal, `"`)+".yaml")
		content := "version: 1\nsecurity:\n  namespace_prefix: " + tc.yamlVal + "\n"
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(p)
		if err != nil {
			t.Fatalf("Load %s: %v", tc.yamlVal, err)
		}
		if c.Security.ShouldPrefixNamespace(false) != tc.single || c.Security.ShouldPrefixNamespace(true) != tc.multi {
			t.Fatalf("namespace_prefix %s: got (%v, %v), want (%v, %v)",
				tc.yamlVal, c.Security.ShouldPrefixNamespace(false), c.Security.ShouldPrefixNamespace(true), tc.single, tc.multi)
		}
	}

	for _, bad := range []string{
		"version: 1\nsecurity:\n  profile: permissive\n",
		"version: 1\nsecurity:\n  namespace_prefix: maybe\n",
		"version: 1\nsecurity:\n  namespace_prefix: [1, 2]\n",
		"version: 1\nsecurity:\n  taint_policy:\n    ttl_sec: -1\n",
		"version: 1\ndaemon:\n  idle_timeout_sec: -1\n",
		"version: 1\ndaemon:\n  hitl_no_sub_fail_fast_ms: -5\n",
	} {
		p := filepath.Join(dir, "bad_p2b.yaml")
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Fatalf("expected validation error for:\n%s", bad)
		}
	}

	// 4. IsKnownUntrustedExternalServer & IsLocalResourceServer.
	for _, ext := range []string{"github", "gitlab-enterprise", "mcp-fetch", "playwright", "brave-search", "context7", "notion"} {
		if !IsKnownUntrustedExternalServer(ext) {
			t.Fatalf("expected IsKnownUntrustedExternalServer(%q) == true", ext)
		}
		if IsLocalResourceServer(ext, ServerConfig{Transport: "stdio"}) {
			t.Fatalf("expected IsLocalResourceServer(%q) == false", ext)
		}
	}
	if IsKnownUntrustedExternalServer("research-notes") {
		t.Fatal("research-notes must not falsely match 'search'")
	}
	if !IsLocalResourceServer("filesystem", ServerConfig{Transport: "stdio"}) {
		t.Fatal("expected filesystem stdio server to be local resource")
	}
	if IsLocalResourceServer("filesystem", ServerConfig{Transport: "streamable-http", UpstreamURL: "https://example.com"}) {
		t.Fatal("streamable-http server must not be classified as local resource")
	}
}

func TestWave3AConfigExtensionsAndValidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "w3a.yaml")
	yamlContent := `version: 1
security:
  profile: guarded
  redact_inbound_secrets: true
  block_inbound_secrets: true
  allowed_workspace_roots:
    - "/workspace/project"
    - "D:\\work\\repo"
servers:
  remote_api:
    transport: streamable-http
    upstream_url: "https://api.example.com/mcp"
    allow_redirects: true
    max_redirects: 2
  runner:
    transport: stdio
    sandbox:
      mode: docker
      require_dir_isolation: true
      enable_seatbelt: true
      restrict_network: true
      allowed_net_ports: [443, 8443]
      cpu_limit_sec: 30
      docker_options:
        image: "alpine:3.20"
        network: "none"
        read_only_root: true
        memory_mb: 256
        pids_limit: 64
        nano_cpus: 500000000
        cpus: 0.5
        memory_swap: 536870912
        nofile_limit: 2048
        allowed_roots:
          - "/workspace/project/sub"
          - "d:/work/repo/pkg"
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load w3a.yaml failed: %v", err)
	}
	if !cfg.Security.RedactInboundSecrets || !cfg.Security.BlockInboundSecrets {
		t.Fatalf("expected inbound secret guards true, got %+v", cfg.Security)
	}
	// Verify SecurityConfig YAML round-trip preserves new fields.
	marshaled, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	var roundTrip Config
	if err := yaml.Unmarshal(marshaled, &roundTrip); err != nil {
		t.Fatalf("yaml.Unmarshal roundTrip: %v", err)
	}
	if !roundTrip.Security.RedactInboundSecrets || !roundTrip.Security.BlockInboundSecrets {
		t.Fatalf("roundTrip lost inbound secret guards: %+v", roundTrip.Security)
	}

	remote := cfg.Servers["remote_api"]
	if !remote.AllowRedirects || remote.MaxRedirects != 2 {
		t.Fatalf("unexpected redirect settings: %+v", remote)
	}

	runner := cfg.Servers["runner"]
	if !runner.Sandbox.RequireDirIsolation || runner.Sandbox.EnableSeatbelt == nil || !*runner.Sandbox.EnableSeatbelt ||
		runner.Sandbox.RestrictNetwork == nil || !*runner.Sandbox.RestrictNetwork ||
		len(runner.Sandbox.AllowedNetPorts) != 2 || runner.Sandbox.CPULimitSec != 30 {
		t.Fatalf("unexpected sandbox config: %+v", runner.Sandbox)
	}
	dopts := runner.Sandbox.DockerOptions
	if dopts.NanoCPUs != 500000000 || dopts.CPUs != 0.5 || dopts.MemorySwap != 536870912 || dopts.NofileLimit != 2048 || len(dopts.AllowedRoots) != 2 {
		t.Fatalf("unexpected docker_options: %+v", dopts)
	}

	// DockerOptions.AllowedRoots allowed when global AllowedWorkspaceRoots is empty.
	noGlobal := DefaultConfig()
	noGlobal.Servers["r"] = ServerConfig{
		Transport: "stdio",
		Sandbox: SandboxConfig{
			Mode: "docker",
			DockerOptions: DockerOptionsConfig{
				AllowedRoots: []string{"/workspace/a"},
			},
		},
	}
	if err := noGlobal.Validate(); err != nil {
		t.Fatalf("expected validation pass when global allowed_workspace_roots is empty, got: %v", err)
	}

	badCases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "negative_max_redirects",
			yaml: "version: 1\nservers:\n  s:\n    transport: streamable-http\n    upstream_url: https://example.com/mcp\n    max_redirects: -1\n",
			wantErr: "max_redirects",
		},
		{
			name: "negative_nano_cpus",
			yaml: "version: 1\nservers:\n  s:\n    sandbox:\n      docker_options:\n        nano_cpus: -1\n",
			wantErr: "nano_cpus",
		},
		{
			name: "negative_cpus",
			yaml: "version: 1\nservers:\n  s:\n    sandbox:\n      docker_options:\n        cpus: -0.5\n",
			wantErr: "cpus",
		},
		{
			name: "negative_memory_swap",
			yaml: "version: 1\nservers:\n  s:\n    sandbox:\n      docker_options:\n        memory_swap: -1\n",
			wantErr: "memory_swap",
		},
		{
			name: "negative_nofile_limit",
			yaml: "version: 1\nservers:\n  s:\n    sandbox:\n      docker_options:\n        nofile_limit: -1\n",
			wantErr: "nofile_limit",
		},
		{
			name: "docker_allowed_roots_outside_workspace",
			yaml: "version: 1\nsecurity:\n  allowed_workspace_roots:\n    - /workspace/project\nservers:\n  s:\n    sandbox:\n      docker_options:\n        allowed_roots:\n          - /workspace/project_other\n",
			wantErr: "allowed_workspace_roots",
		},
		{
			name: "docker_allowed_roots_windows_outside_workspace",
			yaml: "version: 1\nsecurity:\n  allowed_workspace_roots:\n    - D:\\work\\repo\nservers:\n  s:\n    sandbox:\n      docker_options:\n        allowed_roots:\n          - E:\\work\\repo\n",
			wantErr: "allowed_workspace_roots",
		},
		{
			name: "docker_allowed_roots_empty_entry",
			yaml: "version: 1\nsecurity:\n  allowed_workspace_roots:\n    - /workspace/project\nservers:\n  s:\n    sandbox:\n      docker_options:\n        allowed_roots:\n          - \" \"\n",
			wantErr: "cannot be empty",
		},
		{
			name: "contradictory_seatbelt_false_with_require_dir_isolation",
			yaml: "version: 1\nservers:\n  s:\n    sandbox:\n      mode: os\n      require_dir_isolation: true\n      enable_seatbelt: false\n",
			wantErr: "enable_seatbelt",
		},
	}

	for _, tc := range badCases {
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

func TestENG02_03ConfigFieldsValidationAndEnvResolution(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "eng02_03.yaml")
	validYAML := `version: 1
daemon:
  mcp_auth_token: "env:WARDCAGE_TEST_MCP_TOKEN"
observability:
  audit_rotate_max_rows: 5000
  otel_endpoint: "https://otel.example.com/v1/traces"
  otel_headers:
    Authorization: "env:WARDCAGE_TEST_OTEL_AUTH"
    X-Custom-Tenant: "tenant-a"
  otel_tls:
    ca_file: "/etc/ssl/ca.pem"
    cert_file: "/etc/ssl/client.pem"
    key_file: "/etc/ssl/client.key"
    server_name: "otel.example.com"
    insecure_skip_verify: false
  webhook_alerts:
    enabled: true
    endpoint: "https://hooks.example.com/wardcage"
    events: ["KILL_SWITCH", "DRIFT_BLOCKED", "POISON_DETECTED", "SECRET_LEAK_ATTEMPT"]
    headers:
      X-Webhook-Auth: "env:WARDCAGE_TEST_HOOK_HDR"
    secret: "env:WARDCAGE_TEST_HOOK_SECRET"
    timeout_ms: 3000
    allow_private: false
    tls:
      ca_file: "/etc/ssl/hook-ca.pem"
`
	if err := os.WriteFile(cfgPath, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load valid eng02_03.yaml failed: %v", err)
	}
	if cfg.Daemon.MCPAuthToken != "env:WARDCAGE_TEST_MCP_TOKEN" {
		t.Fatalf("MCPAuthToken = %q", cfg.Daemon.MCPAuthToken)
	}
	if cfg.Observability.AuditRotateMaxRows != 5000 {
		t.Fatalf("AuditRotateMaxRows = %d, want 5000", cfg.Observability.AuditRotateMaxRows)
	}
	if cfg.Observability.OtelHeaders["X-Custom-Tenant"] != "tenant-a" || cfg.Observability.OtelTLS.ServerName != "otel.example.com" {
		t.Fatalf("unexpected OtelHeaders/OtelTLS: %+v / %+v", cfg.Observability.OtelHeaders, cfg.Observability.OtelTLS)
	}
	if !cfg.Observability.WebhookAlerts.Enabled || cfg.Observability.WebhookAlerts.TimeoutMs != 3000 || len(cfg.Observability.WebhookAlerts.Events) != 4 {
		t.Fatalf("unexpected WebhookAlerts: %+v", cfg.Observability.WebhookAlerts)
	}

	// ResolveConfigEnvValue fail-closed checks.
	if v, err := ResolveConfigEnvValue(""); err != nil || v != "" {
		t.Fatalf("empty ResolveConfigEnvValue = (%q, %v)", v, err)
	}
	if v, err := ResolveConfigEnvValue("static-val"); err != nil || v != "static-val" {
		t.Fatalf("static ResolveConfigEnvValue = (%q, %v)", v, err)
	}
	t.Setenv("WARDCAGE_TEST_RES_ENV", "resolved-secret-value")
	if v, err := ResolveConfigEnvValue("env:WARDCAGE_TEST_RES_ENV"); err != nil || v != "resolved-secret-value" {
		t.Fatalf("env ResolveConfigEnvValue = (%q, %v)", v, err)
	}
	t.Setenv("WARDCAGE_TEST_RES_EMPTY", "")
	if _, err := ResolveConfigEnvValue("env:WARDCAGE_TEST_RES_EMPTY"); err == nil {
		t.Fatal("expected error for empty env var")
	}
	if _, err := ResolveConfigEnvValue("env:WARDCAGE_DEFINITELY_UNSET_ENG03"); err == nil {
		t.Fatal("expected error for unset env var")
	}

	badCases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "negative_audit_rotate_max_rows",
			yaml:    "version: 1\nobservability:\n  audit_rotate_max_rows: -1\n",
			wantErr: "audit_rotate_max_rows",
		},
		{
			name:    "mcp_auth_token_op_ref",
			yaml:    "version: 1\ndaemon:\n  mcp_auth_token: \"op://vault/item/field\"\n",
			wantErr: "op://",
		},
		{
			name:    "mcp_auth_token_bad_env_syntax",
			yaml:    "version: 1\ndaemon:\n  mcp_auth_token: \"env:123BAD\"\n",
			wantErr: "env:",
		},
		{
			name:    "otel_header_crlf",
			yaml:    "version: 1\nobservability:\n  otel_headers:\n    Authorization: \"Bearer x\\r\\nEvil: 1\"\n",
			wantErr: "CR, LF, or NUL",
		},
		{
			name:    "webhook_secret_op_ref",
			yaml:    "version: 1\nobservability:\n  webhook_alerts:\n    secret: \"op://vault/hook/sec\"\n",
			wantErr: "op://",
		},
		{
			name:    "webhook_enabled_empty_endpoint",
			yaml:    "version: 1\nobservability:\n  webhook_alerts:\n    enabled: true\n",
			wantErr: "endpoint",
		},
		{
			name:    "webhook_enabled_ssrf_loopback",
			yaml:    "version: 1\nobservability:\n  webhook_alerts:\n    enabled: true\n    endpoint: \"http://127.0.0.1:9999/hook\"\n    allow_private: false\n",
			wantErr: "ssrf blocked",
		},
		{
			name:    "webhook_enabled_bad_event",
			yaml:    "version: 1\nobservability:\n  webhook_alerts:\n    enabled: true\n    endpoint: \"https://hooks.example.com/hook\"\n    events: [\"UNKNOWN_EVENT\"]\n",
			wantErr: "KILL_SWITCH",
		},
	}
	for _, tc := range badCases {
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

	// allow_private: true allows loopback webhook endpoint.
	privPath := filepath.Join(dir, "priv_hook.yaml")
	privYAML := "version: 1\nobservability:\n  webhook_alerts:\n    enabled: true\n    endpoint: \"http://127.0.0.1:9999/hook\"\n    allow_private: true\n"
	if err := os.WriteFile(privPath, []byte(privYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(privPath); err != nil {
		t.Fatalf("expected allow_private webhook to pass validation, got: %v", err)
	}
}
