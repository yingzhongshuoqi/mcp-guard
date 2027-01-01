package config

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

const (
	DefaultVersion             = 1
	DefaultListen              = "127.0.0.1:8787"
	DefaultHitlTimeoutSec      = 60
	DefaultActionDeny          = "deny"
	DefaultActionAllow         = "allow"
	DefaultMaxFrameBytes       = 4194304 // 4 MiB
	DefaultMaxResponseBytes    = 1048576 // 1 MiB
	DefaultMaxJSONDepth        = 64
	DefaultClassifierTimeoutMs        = 150
	DefaultGuardedClassifierTimeoutMs = 1000
	DefaultSQLitePath          = "~/.wardcage/ledger.db"
	DefaultSQLiteSynchronous   = "NORMAL"
	DefaultAuditLowRiskFlushMs = 10
	DefaultOtelRingBufferBytes = 4194304 // 4 MiB
	MaxOtelRingBufferBytes     = 8388608 // 8 MiB
	DefaultServerTimeoutMs            = 5000
	EnvStateDir                       = "WARDCAGE_STATE_DIR"
	maxExtendsDepth                   = 4
)

type Config struct {
	Version       int                     `yaml:"version"`
	Extends       string                  `yaml:"extends,omitempty"`
	Daemon        DaemonConfig            `yaml:"daemon"`
	Security      SecurityConfig          `yaml:"security"`
	Observability ObservabilityConfig     `yaml:"observability"`
	Servers       map[string]ServerConfig `yaml:"servers"`
}

type DaemonConfig struct {
	Listen              string   `yaml:"listen"`           // default "127.0.0.1:8787"
	StrictDaemon        bool     `yaml:"strict_daemon"`    // default true
	WriteTokenFile      bool     `yaml:"write_token_file"` // default false
	HitlTimeoutSec      int      `yaml:"hitl_timeout_sec"` // default 60
	IdleTimeoutSec      int      `yaml:"idle_timeout_sec,omitempty"`
	AutoOpenUIOnHITL    *bool    `yaml:"auto_open_ui_on_hitl,omitempty"`
	HitlNoSubFailFastMs int      `yaml:"hitl_no_sub_fail_fast_ms,omitempty"`
	AllowedOrigins      []string `yaml:"allowed_origins"` // default ["http://127.0.0.1:<port>", "http://localhost:<port>"] derived dynamically when empty
	StateDir            string   `yaml:"state_dir,omitempty"`
	MCPAuthToken        string   `yaml:"mcp_auth_token,omitempty"`
}

type SecurityConfig struct {
	Profile                     string               `yaml:"profile,omitempty"`        // "" | "guarded" | "strict" | "observe"
	DefaultAction               string               `yaml:"default_action"`           // default "deny"
	MaxFrameBytes               int                  `yaml:"max_frame_bytes"`          // default 4194304 (4 MiB)
	MaxResponseBytes            int                  `yaml:"max_response_bytes"`       // default 1048576 (1 MiB)
	MaxJSONDepth                int                  `yaml:"max_json_depth"`           // default 64
	NamespacePrefix             bool                 `yaml:"namespace_prefix"`         // default true
	NamespacePrefixMode         string               `yaml:"-"`                        // "auto" | "always" | "never" | ""
	TrustOnFirstUse             *bool                `yaml:"trust_on_first_use,omitempty"`
	AutoWorkspaceFromArgs       bool                 `yaml:"auto_workspace_from_args,omitempty"`
	AllowIntraWorkspaceSymlinks *bool                `yaml:"allow_intra_workspace_symlinks,omitempty"`
	AllowedWorkspaceRoots       []string             `yaml:"allowed_workspace_roots"`
	RedactInboundSecrets        bool                 `yaml:"redact_inbound_secrets,omitempty"`
	BlockInboundSecrets         bool                 `yaml:"block_inbound_secrets,omitempty"`
	ClassifierHook              ClassifierHookConfig `yaml:"classifier_hook"`
	TaintPolicy                 TaintPolicyConfig    `yaml:"taint_policy"`

	defaultActionSet   bool
	namespacePrefixSet bool
	autoWorkspaceSet   bool
	classifierHookSet  bool
}

type ClassifierHookConfig struct {
	Enabled   bool   `yaml:"enabled"`            // default false
	TimeoutMs int    `yaml:"timeout_ms"`         // default 150
	Endpoint  string `yaml:"endpoint,omitempty"` // optional webhook URL
	Mode      string `yaml:"mode,omitempty"`     // "" / "heuristic" (default) | "contextual" | "webhook"
}

type TaintPolicyConfig struct {
	BlockTagsWhenTainted       []string `yaml:"block_tags_when_tainted"`
	RequireHitlTagsWhenTainted []string `yaml:"require_hitl_tags_when_tainted"`
	HitlInsteadOfBlockTags     []string `yaml:"hitl_instead_of_block_tags,omitempty"`
	TTLSec                     int      `yaml:"ttl_sec,omitempty"`
}

type OtelTLSConfig struct {
	CAFile             string `yaml:"ca_file,omitempty"`
	CertFile           string `yaml:"cert_file,omitempty"`
	KeyFile            string `yaml:"key_file,omitempty"`
	ServerName         string `yaml:"server_name,omitempty"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify,omitempty"`
}

type WebhookAlertsConfig struct {
	Enabled      bool              `yaml:"enabled,omitempty"`
	Endpoint     string            `yaml:"endpoint,omitempty"`
	Events       []string          `yaml:"events,omitempty"`
	Headers      map[string]string `yaml:"headers,omitempty"`
	Secret       string            `yaml:"secret,omitempty"`
	TimeoutMs    int               `yaml:"timeout_ms,omitempty"`
	AllowPrivate bool              `yaml:"allow_private,omitempty"`
	TLS          OtelTLSConfig     `yaml:"tls,omitempty"`
}

type ObservabilityConfig struct {
	SQLitePath          string              `yaml:"sqlite_path"`             // default "~/.wardcage/ledger.db"
	SQLiteSynchronous   string              `yaml:"sqlite_synchronous"`      // default "NORMAL"
	AuditLowRiskFlushMs int                 `yaml:"audit_low_risk_flush_ms"` // default 10
	AuditRotateMaxRows  int                 `yaml:"audit_rotate_max_rows,omitempty"`
	OtelEndpoint        string              `yaml:"otel_endpoint"`
	OtelRingBufferBytes int                 `yaml:"otel_ring_buffer_bytes"` // default 4194304
	OtelHeaders         map[string]string   `yaml:"otel_headers,omitempty"`
	OtelTLS             OtelTLSConfig       `yaml:"otel_tls,omitempty"`
	WebhookAlerts       WebhookAlertsConfig `yaml:"webhook_alerts,omitempty"`
}

type ServerConfig struct {
	Transport            string                `yaml:"transport"` // "stdio" | "streamable-http"
	UpstreamURL          string                `yaml:"upstream_url"`
	AllowPrivateUpstream bool                  `yaml:"allow_private_upstream"` // default false
	AllowedUpstreamCIDRs []string              `yaml:"allowed_upstream_cidrs,omitempty"`
	AllowedUpstreamHosts []string              `yaml:"allowed_upstream_hosts,omitempty"`
	AllowRedirects       bool                  `yaml:"allow_redirects,omitempty"`
	MaxRedirects         int                   `yaml:"max_redirects,omitempty"`
	TrustOnFirstUse      bool                  `yaml:"trust_on_first_use"`     // default false
	TrustOnFirstUseSet   bool                  `yaml:"-"`
	TimeoutMs            int                   `yaml:"timeout_ms"` // default 5000
	StreamTimeoutMs      int                   `yaml:"stream_timeout_ms,omitempty"`
	UntrustedSource      bool                  `yaml:"untrusted_source"`
	UntrustedSourceSet   bool                  `yaml:"-"`
	WorkspaceRoot        string                `yaml:"workspace_root,omitempty"`
	ClientEnvAllowlist   []string              `yaml:"client_env_allowlist,omitempty"`
	AuthBearerSecret     string                `yaml:"auth_bearer_secret,omitempty"`
	OptionalAuth         bool                  `yaml:"optional_auth,omitempty"`
	UpstreamHeaders      map[string]string     `yaml:"upstream_headers,omitempty"`
	ForwardClientAuth    bool                  `yaml:"forward_client_auth,omitempty"`
	PassthroughEnv       []string              `yaml:"passthrough_env,omitempty"`
	ReverseRequests      ReverseRequestsConfig `yaml:"reverse_requests"`
	Sandbox              SandboxConfig         `yaml:"sandbox"`
	InjectedSecrets      map[string]string     `yaml:"injected_secrets"`
	AllowTools           []AllowToolConfig     `yaml:"allow_tools"`
	AllowResources       []AllowResourceConfig `yaml:"allow_resources"`
	AllowPrompts         []AllowPromptConfig   `yaml:"allow_prompts,omitempty"`
}

type ReverseRequestsConfig struct {
	Sampling    string `yaml:"sampling"`    // "deny" | "hitl"
	Elicitation string `yaml:"elicitation"` // "deny" | "hitl"
}

type SandboxConfig struct {
	Mode                string              `yaml:"mode"` // "os" | "docker" | "none"
	RequireDirIsolation bool                `yaml:"require_dir_isolation,omitempty"`
	EnableSeatbelt      *bool               `yaml:"enable_seatbelt,omitempty"`
	RestrictNetwork     *bool               `yaml:"restrict_network,omitempty"`
	AllowedNetPorts     []uint16            `yaml:"allowed_net_ports,omitempty"`
	CPULimitSec         uint64              `yaml:"cpu_limit_sec,omitempty"`
	LowIntegrity        *bool               `yaml:"low_integrity,omitempty"`
	MemoryLimitMB       int                 `yaml:"memory_limit_mb,omitempty"`
	DockerOptions       DockerOptionsConfig `yaml:"docker_options"`
}

type DockerOptionsConfig struct {
	Image          string   `yaml:"image,omitempty"`
	Network        string   `yaml:"network"`
	ReadOnlyRoot   bool     `yaml:"read_only_root"`
	ReadOnly       bool     `yaml:"read_only"`
	MemoryMB       int      `yaml:"memory_mb"`
	Memory         string   `yaml:"memory"`
	PidsLimit      int      `yaml:"pids_limit"`
	NanoCPUs       int64    `yaml:"nano_cpus,omitempty"`
	CPUs           float64  `yaml:"cpus,omitempty"`
	MemorySwap     int64    `yaml:"memory_swap,omitempty"`
	NofileLimit    int64    `yaml:"nofile_limit,omitempty"`
	AllowedRoots   []string `yaml:"allowed_roots,omitempty"`
	User           string   `yaml:"user,omitempty"`
	AutoPull       bool     `yaml:"auto_pull,omitempty"`
}

type AllowToolConfig struct {
	Name                    string            `yaml:"name"`
	RiskLevel               string            `yaml:"risk_level"`
	Tags                    []string          `yaml:"tags"`
	RequireHitl             bool              `yaml:"require_hitl"`
	PathArgFields           []string          `yaml:"path_arg_fields"`
	OptionalPathArgFields   []string          `yaml:"optional_path_arg_fields,omitempty"`
	PathPrefixes            []string          `yaml:"path_prefixes"`
	CelCondition            string            `yaml:"cel_condition"`
	FieldRoles              map[string]string `yaml:"field_roles,omitempty"`
	SuppressRules           []string          `yaml:"suppress_rules,omitempty"`
	SchemaOverrides         map[string]any    `yaml:"schema_overrides,omitempty"`
}

type AllowResourceConfig struct {
	URIPrefix   string   `yaml:"uri_prefix"`
	TaintOnRead []string `yaml:"taint_on_read"`
	RiskLevel   string   `yaml:"risk_level,omitempty"`
	RequireHitl bool     `yaml:"require_hitl,omitempty"`
}

type AllowPromptConfig struct {
	Name        string   `yaml:"name"`
	RiskLevel   string   `yaml:"risk_level,omitempty"`
	RequireHitl bool     `yaml:"require_hitl,omitempty"`
	TaintOnRead []string `yaml:"taint_on_read,omitempty"`
}

// UnmarshalYAML parses SecurityConfig while supporting flexible namespace_prefix
// values (boolean or "auto" | "always" | "never" | "true" | "false") and tracking
// explicitly configured fields so profile defaults apply only to omitted settings.
func (s *SecurityConfig) UnmarshalYAML(value *yaml.Node) error {
	if value == nil {
		return nil
	}
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("security must be a mapping")
	}

	present := make(map[string]bool, len(value.Content)/2)
	var nsNode *yaml.Node
	for i := 0; i+1 < len(value.Content); i += 2 {
		k := strings.TrimSpace(value.Content[i].Value)
		if k != "" {
			present[k] = true
			if k == "namespace_prefix" {
				nsNode = value.Content[i+1]
			}
		}
	}

	type rawSecurityConfig struct {
		Profile                     string               `yaml:"profile,omitempty"`
		DefaultAction               string               `yaml:"default_action"`
		MaxFrameBytes               int                  `yaml:"max_frame_bytes"`
		MaxResponseBytes            int                  `yaml:"max_response_bytes"`
		MaxJSONDepth                int                  `yaml:"max_json_depth"`
		NamespacePrefix             any                  `yaml:"namespace_prefix,omitempty"`
		TrustOnFirstUse             *bool                `yaml:"trust_on_first_use,omitempty"`
		AutoWorkspaceFromArgs       bool                 `yaml:"auto_workspace_from_args,omitempty"`
		AllowIntraWorkspaceSymlinks *bool                `yaml:"allow_intra_workspace_symlinks,omitempty"`
		AllowedWorkspaceRoots       []string             `yaml:"allowed_workspace_roots"`
		RedactInboundSecrets        bool                 `yaml:"redact_inbound_secrets,omitempty"`
		BlockInboundSecrets         bool                 `yaml:"block_inbound_secrets,omitempty"`
		ClassifierHook              ClassifierHookConfig `yaml:"classifier_hook"`
		TaintPolicy                 TaintPolicyConfig    `yaml:"taint_policy"`
	}

	raw := rawSecurityConfig{
		Profile:                     s.Profile,
		DefaultAction:               s.DefaultAction,
		MaxFrameBytes:               s.MaxFrameBytes,
		MaxResponseBytes:            s.MaxResponseBytes,
		MaxJSONDepth:                s.MaxJSONDepth,
		TrustOnFirstUse:             s.TrustOnFirstUse,
		AutoWorkspaceFromArgs:       s.AutoWorkspaceFromArgs,
		AllowIntraWorkspaceSymlinks: s.AllowIntraWorkspaceSymlinks,
		AllowedWorkspaceRoots:       s.AllowedWorkspaceRoots,
		RedactInboundSecrets:        s.RedactInboundSecrets,
		BlockInboundSecrets:         s.BlockInboundSecrets,
		ClassifierHook:              s.ClassifierHook,
		TaintPolicy:                 s.TaintPolicy,
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}

	s.Profile = strings.ToLower(strings.TrimSpace(raw.Profile))
	s.DefaultAction = raw.DefaultAction
	s.MaxFrameBytes = raw.MaxFrameBytes
	s.MaxResponseBytes = raw.MaxResponseBytes
	s.MaxJSONDepth = raw.MaxJSONDepth
	s.TrustOnFirstUse = raw.TrustOnFirstUse
	s.AutoWorkspaceFromArgs = raw.AutoWorkspaceFromArgs
	s.AllowIntraWorkspaceSymlinks = raw.AllowIntraWorkspaceSymlinks
	s.AllowedWorkspaceRoots = raw.AllowedWorkspaceRoots
	s.RedactInboundSecrets = raw.RedactInboundSecrets
	s.BlockInboundSecrets = raw.BlockInboundSecrets
	s.ClassifierHook = raw.ClassifierHook
	s.TaintPolicy = raw.TaintPolicy

	s.defaultActionSet = s.defaultActionSet || present["default_action"]
	s.namespacePrefixSet = s.namespacePrefixSet || present["namespace_prefix"]
	s.autoWorkspaceSet = s.autoWorkspaceSet || present["auto_workspace_from_args"]
	s.classifierHookSet = s.classifierHookSet || present["classifier_hook"]

	if nsNode != nil {
		if nsNode.Kind != yaml.ScalarNode {
			return errors.New(`invalid security.namespace_prefix: expected boolean or "auto"|"always"|"never"`)
		}
		switch nsNode.Tag {
		case "!!bool":
			var b bool
			if err := nsNode.Decode(&b); err != nil {
				return fmt.Errorf("invalid security.namespace_prefix: %w", err)
			}
			s.NamespacePrefix = b
			if b {
				s.NamespacePrefixMode = "always"
			} else {
				s.NamespacePrefixMode = "never"
			}
		case "!!str":
			mode := strings.ToLower(strings.TrimSpace(nsNode.Value))
			switch mode {
			case "auto":
				s.NamespacePrefix = false
				s.NamespacePrefixMode = "auto"
			case "always", "true":
				s.NamespacePrefix = true
				s.NamespacePrefixMode = "always"
			case "never", "false":
				s.NamespacePrefix = false
				s.NamespacePrefixMode = "never"
			default:
				return fmt.Errorf("invalid security.namespace_prefix %q: must be boolean or \"auto\"|\"always\"|\"never\"", nsNode.Value)
			}
		default:
			return errors.New(`invalid security.namespace_prefix: expected boolean or "auto"|"always"|"never"`)
		}
	}
	return nil
}

// MarshalYAML serializes SecurityConfig while preserving namespace_prefix: auto | true | false.
func (s SecurityConfig) MarshalYAML() (any, error) {
	var nsVal any = s.NamespacePrefix
	switch strings.ToLower(strings.TrimSpace(s.NamespacePrefixMode)) {
	case "auto":
		nsVal = "auto"
	case "always", "true":
		nsVal = true
	case "never", "false":
		nsVal = false
	}

	type marshalSecurityConfig struct {
		Profile                     string               `yaml:"profile,omitempty"`
		DefaultAction               string               `yaml:"default_action"`
		MaxFrameBytes               int                  `yaml:"max_frame_bytes"`
		MaxResponseBytes            int                  `yaml:"max_response_bytes"`
		MaxJSONDepth                int                  `yaml:"max_json_depth"`
		NamespacePrefix             any                  `yaml:"namespace_prefix"`
		TrustOnFirstUse             *bool                `yaml:"trust_on_first_use,omitempty"`
		AutoWorkspaceFromArgs       bool                 `yaml:"auto_workspace_from_args,omitempty"`
		AllowIntraWorkspaceSymlinks *bool                `yaml:"allow_intra_workspace_symlinks,omitempty"`
		AllowedWorkspaceRoots       []string             `yaml:"allowed_workspace_roots,omitempty"`
		RedactInboundSecrets        bool                 `yaml:"redact_inbound_secrets,omitempty"`
		BlockInboundSecrets         bool                 `yaml:"block_inbound_secrets,omitempty"`
		ClassifierHook              ClassifierHookConfig `yaml:"classifier_hook"`
		TaintPolicy                 TaintPolicyConfig    `yaml:"taint_policy,omitempty"`
	}

	return marshalSecurityConfig{
		Profile:                     s.Profile,
		DefaultAction:               s.DefaultAction,
		MaxFrameBytes:               s.MaxFrameBytes,
		MaxResponseBytes:            s.MaxResponseBytes,
		MaxJSONDepth:                s.MaxJSONDepth,
		NamespacePrefix:             nsVal,
		TrustOnFirstUse:             s.TrustOnFirstUse,
		AutoWorkspaceFromArgs:       s.AutoWorkspaceFromArgs,
		AllowIntraWorkspaceSymlinks: s.AllowIntraWorkspaceSymlinks,
		AllowedWorkspaceRoots:       s.AllowedWorkspaceRoots,
		RedactInboundSecrets:        s.RedactInboundSecrets,
		BlockInboundSecrets:         s.BlockInboundSecrets,
		ClassifierHook:              s.ClassifierHook,
		TaintPolicy:                 s.TaintPolicy,
	}, nil
}

// UnmarshalYAML tracks explicit server-level boolean flags such as untrusted_source
// and trust_on_first_use so profile defaults never override explicit false settings.
func (s *ServerConfig) UnmarshalYAML(value *yaml.Node) error {
	if value == nil {
		return nil
	}
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("server config must be a mapping")
	}

	present := make(map[string]bool, len(value.Content)/2)
	for i := 0; i+1 < len(value.Content); i += 2 {
		k := strings.TrimSpace(value.Content[i].Value)
		if k != "" {
			present[k] = true
		}
	}

	type rawServerConfig ServerConfig
	var raw rawServerConfig
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*s = ServerConfig(raw)
	s.TrustOnFirstUseSet = present["trust_on_first_use"]
	s.UntrustedSourceSet = present["untrusted_source"]
	return nil
}

// EffectiveProfile returns the normalized effective security posture:
// "guarded", "strict", "observe", or "" (legacy explicit default_action: allow).
func (s SecurityConfig) EffectiveProfile() string {
	switch strings.ToLower(strings.TrimSpace(s.Profile)) {
	case "guarded":
		return "guarded"
	case "strict":
		return "strict"
	case "observe":
		return "observe"
	case "":
		if strings.EqualFold(strings.TrimSpace(s.DefaultAction), DefaultActionAllow) {
			return ""
		}
		return "strict"
	default:
		return strings.ToLower(strings.TrimSpace(s.Profile))
	}
}

// EffectiveTrustOnFirstUse resolves whether TOFU is enabled for srv.
func (s SecurityConfig) EffectiveTrustOnFirstUse(srv ServerConfig) bool {
	if srv.TrustOnFirstUseSet {
		return srv.TrustOnFirstUse
	}
	if srv.TrustOnFirstUse {
		return true
	}
	if s.TrustOnFirstUse != nil {
		return *s.TrustOnFirstUse
	}
	p := s.EffectiveProfile()
	return p == "guarded" || p == "observe"
}

// ShouldPrefixNamespace resolves namespace prefixing for single- vs multi-server sessions.
func (s SecurityConfig) ShouldPrefixNamespace(isMultiServer bool) bool {
	switch strings.ToLower(strings.TrimSpace(s.NamespacePrefixMode)) {
	case "auto":
		return isMultiServer
	case "always", "true":
		return true
	case "never", "false":
		return false
	default:
		return s.NamespacePrefix
	}
}

// EffectiveAllowIntraWorkspaceSymlinks resolves whether intra-workspace symlinks are permitted.
func (s SecurityConfig) EffectiveAllowIntraWorkspaceSymlinks() bool {
	if s.AllowIntraWorkspaceSymlinks != nil {
		return *s.AllowIntraWorkspaceSymlinks
	}
	p := s.EffectiveProfile()
	return p == "guarded" || p == "observe"
}

// EffectiveProfile returns the normalized effective security posture on Config.
func (c *Config) EffectiveProfile() string {
	if c == nil {
		return "strict"
	}
	return c.Security.EffectiveProfile()
}

// EffectiveTrustOnFirstUse resolves whether TOFU is enabled for srv on Config.
func (c *Config) EffectiveTrustOnFirstUse(srv ServerConfig) bool {
	if c == nil {
		return srv.TrustOnFirstUse
	}
	return c.Security.EffectiveTrustOnFirstUse(srv)
}

// EffectiveAllowIntraWorkspaceSymlinks resolves whether intra-workspace symlinks are permitted.
func (c *Config) EffectiveAllowIntraWorkspaceSymlinks() bool {
	if c == nil {
		return false
	}
	return c.Security.EffectiveAllowIntraWorkspaceSymlinks()
}

var (
	knownExternalBrandSubstrings = []string{
		"github", "gitlab", "playwright", "puppeteer", "firecrawl", "context7",
	}
	knownExternalTokens = map[string]bool{
		"github":     true,
		"gitlab":     true,
		"fetch":      true,
		"playwright": true,
		"puppeteer":  true,
		"browser":    true,
		"search":     true,
		"brave":      true,
		"tavily":     true,
		"firecrawl":  true,
		"gmail":      true,
		"email":      true,
		"slack":      true,
		"discord":    true,
		"linear":     true,
		"jira":       true,
		"context7":   true,
		"notion":     true,
	}
	knownLocalResourceTokens = map[string]bool{
		"filesystem": true,
		"fs":         true,
		"file":       true,
		"files":      true,
		"git":        true,
		"sqlite":     true,
		"workspace":  true,
		"repo":       true,
		"dir":        true,
		"directory":  true,
		"disk":       true,
		"local":      true,
		"obsidian":   true,
		"project":    true,
	}
)

func splitServerIDTokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(strings.TrimSpace(s)), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
}

// IsKnownUntrustedExternalServer reports whether serverID matches known
// external/network MCP server identifiers that consume untrusted third-party data.
func IsKnownUntrustedExternalServer(serverID string) bool {
	lower := strings.ToLower(strings.TrimSpace(serverID))
	if lower == "" {
		return false
	}
	for _, sub := range knownExternalBrandSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	for _, tok := range splitServerIDTokens(lower) {
		if knownExternalTokens[tok] {
			return true
		}
	}
	return false
}

// IsLocalResourceServer reports whether serverID / srv represents a local
// filesystem, git, sqlite, or workspace stdio server rather than a remote API server.
func IsLocalResourceServer(serverID string, srv ServerConfig) bool {
	transport := strings.ToLower(strings.TrimSpace(srv.Transport))
	if transport == "streamable-http" {
		return false
	}
	if strings.TrimSpace(srv.WorkspaceRoot) != "" {
		return true
	}
	for _, tool := range srv.AllowTools {
		if len(tool.PathArgFields) > 0 || len(tool.OptionalPathArgFields) > 0 {
			return true
		}
	}
	if IsKnownUntrustedExternalServer(serverID) {
		return false
	}
	for _, tok := range splitServerIDTokens(serverID) {
		if knownLocalResourceTokens[tok] {
			return true
		}
	}
	return false
}

// DefaultConfig returns a Config populated with secure M0 default values.
// When daemon.allowed_origins is omitted, it remains empty so the HTTP server
// derives defaults from its bound listener address.
func DefaultConfig() *Config {
	return &Config{
		Version: DefaultVersion,
		Daemon: DaemonConfig{
			Listen:         DefaultListen,
			StrictDaemon:   true,
			WriteTokenFile: false,
			HitlTimeoutSec: DefaultHitlTimeoutSec,
		},
		Security: SecurityConfig{
			DefaultAction:    DefaultActionDeny,
			MaxFrameBytes:    DefaultMaxFrameBytes,
			MaxResponseBytes: DefaultMaxResponseBytes,
			MaxJSONDepth:     DefaultMaxJSONDepth,
			NamespacePrefix:  true,
			ClassifierHook: ClassifierHookConfig{
				Enabled:   false,
				TimeoutMs: DefaultClassifierTimeoutMs,
			},
		},
		Observability: ObservabilityConfig{
			SQLitePath:          DefaultSQLitePath,
			SQLiteSynchronous:   DefaultSQLiteSynchronous,
			AuditLowRiskFlushMs: DefaultAuditLowRiskFlushMs,
			OtelRingBufferBytes: DefaultOtelRingBufferBytes,
		},
		Servers: make(map[string]ServerConfig),
	}
}

// NewGuardedDefaultConfig returns a Config configured with the v0.3.0 Balanced Guarded
// OOBE posture (`profile: "guarded"`, `namespace_prefix: "auto"`, contextual classifier).
func NewGuardedDefaultConfig() *Config {
	cfg := DefaultConfig()
	tofu := true
	allowSymlinks := true
	cfg.Security.Profile = "guarded"
	cfg.Security.DefaultAction = DefaultActionAllow
	cfg.Security.NamespacePrefix = false
	cfg.Security.NamespacePrefixMode = "auto"
	cfg.Security.TrustOnFirstUse = &tofu
	cfg.Security.AutoWorkspaceFromArgs = true
	cfg.Security.AllowIntraWorkspaceSymlinks = &allowSymlinks
	cfg.Security.ClassifierHook = ClassifierHookConfig{
		Enabled:   true,
		Mode:      "contextual",
		TimeoutMs: DefaultGuardedClassifierTimeoutMs,
	}
	return cfg
}

// Load reads a YAML configuration file, resolves any extends inheritance chain,
// overlays it onto DefaultConfig(), applies profile and per-server defaults,
// and validates the resulting configuration.
func Load(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("config path cannot be empty")
	}

	active := make(map[string]bool)
	cfg, err := loadConfigLayer(filepath.Clean(path), 0, active)
	if err != nil {
		return nil, err
	}
	if cfg.Servers == nil {
		cfg.Servers = make(map[string]ServerConfig)
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Security.Profile)) {
	case "strict":
		cfg.Security.DefaultAction = DefaultActionDeny
	case "guarded", "observe":
		if !cfg.Security.defaultActionSet {
			cfg.Security.DefaultAction = DefaultActionAllow
		}
		if !cfg.Security.autoWorkspaceSet {
			cfg.Security.AutoWorkspaceFromArgs = true
		}
		if !cfg.Security.namespacePrefixSet && cfg.Security.NamespacePrefixMode == "" {
			cfg.Security.NamespacePrefixMode = "auto"
			cfg.Security.NamespacePrefix = false
		}
		if !cfg.Security.classifierHookSet {
			cfg.Security.ClassifierHook = ClassifierHookConfig{
				Enabled:   true,
				Mode:      "contextual",
				TimeoutMs: DefaultGuardedClassifierTimeoutMs,
			}
		}
	}

	effectiveProfile := cfg.EffectiveProfile()
	for id, srv := range cfg.Servers {
		if srv.Transport == "" {
			srv.Transport = "stdio"
		}
		if srv.TimeoutMs == 0 {
			srv.TimeoutMs = DefaultServerTimeoutMs
		}
		if effectiveProfile == "guarded" && !srv.UntrustedSourceSet && IsKnownUntrustedExternalServer(id) {
			srv.UntrustedSource = true
		}
		cfg.Servers[id] = srv
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func loadConfigLayer(path string, depth int, active map[string]bool) (*Config, error) {
	canonPath := canonicalExtendsPath(path)
	if active[canonPath] {
		return nil, fmt.Errorf("config extends cycle detected: %s", path)
	}
	active[canonPath] = true
	defer delete(active, canonPath)

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	var header struct {
		Extends string `yaml:"extends"`
	}
	if err := yaml.Unmarshal(data, &header); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}

	trimmedExtends := strings.TrimSpace(header.Extends)
	if trimmedExtends == "" {
		cfg := DefaultConfig()
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
		return cfg, nil
	}

	parentPath, err := resolveExtendsPath(path, trimmedExtends)
	if err != nil {
		return nil, fmt.Errorf("resolve extends in %q: %w", path, err)
	}
	if active[canonicalExtendsPath(parentPath)] {
		return nil, fmt.Errorf("config extends cycle detected: %s", parentPath)
	}
	if depth >= maxExtendsDepth {
		return nil, fmt.Errorf("config extends depth limit exceeded (max %d)", maxExtendsDepth)
	}

	baseCfg, err := loadConfigLayer(parentPath, depth+1, active)
	if err != nil {
		return nil, err
	}

	// 记录基准配置的状态，确保合并后 AllowedWorkspaceRoots 去重并集且 strict/deny 不降级。
	baseRoots := append([]string(nil), baseCfg.Security.AllowedWorkspaceRoots...)
	baseProfile := strings.ToLower(strings.TrimSpace(baseCfg.Security.Profile))
	baseDefaultAction := strings.ToLower(strings.TrimSpace(baseCfg.Security.DefaultAction))
	baseDefaultActionSet := baseCfg.Security.defaultActionSet

	// 探测子配置显式字段，防止把基准配置的 profile/default_action 误判为子配置所设。
	var childOnly struct {
		Security SecurityConfig `yaml:"security"`
	}
	if err := yaml.Unmarshal(data, &childOnly); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	childProfile := strings.ToLower(strings.TrimSpace(childOnly.Security.Profile))
	childDefaultAction := strings.ToLower(strings.TrimSpace(childOnly.Security.DefaultAction))
	childDefaultActionSet := childOnly.Security.defaultActionSet

	if err := yaml.Unmarshal(data, baseCfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	baseCfg.Extends = header.Extends
	baseCfg.Security.AllowedWorkspaceRoots = mergeUniqueStrings(baseRoots, baseCfg.Security.AllowedWorkspaceRoots)

	// 严格模式不降级：任一层显式声明 profile: strict 或 default_action: deny 时，合并结果不可降级为 guarded/allow。
	if baseProfile == "strict" || childProfile == "strict" {
		baseCfg.Security.Profile = "strict"
		baseCfg.Security.DefaultAction = DefaultActionDeny
		baseCfg.Security.defaultActionSet = true
	} else if (baseDefaultActionSet && baseDefaultAction == DefaultActionDeny) ||
		(childDefaultActionSet && childDefaultAction == DefaultActionDeny) {
		baseCfg.Security.DefaultAction = DefaultActionDeny
		baseCfg.Security.defaultActionSet = true
		if strings.EqualFold(baseCfg.Security.Profile, "guarded") || strings.EqualFold(baseCfg.Security.Profile, "observe") {
			baseCfg.Security.Profile = ""
		}
	}

	return baseCfg, nil
}

func resolveExtendsPath(currentYAMLPath, rawExtends string) (string, error) {
	trimmed := strings.TrimSpace(rawExtends)
	if trimmed == "" {
		return "", errors.New("extends path cannot be empty")
	}
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		if trimmed == "~" {
			return filepath.Clean(home), nil
		}
		return filepath.Clean(filepath.Join(home, trimmed[2:])), nil
	}
	if filepath.IsAbs(trimmed) {
		return filepath.Clean(trimmed), nil
	}
	return filepath.Clean(filepath.Join(filepath.Dir(currentYAMLPath), trimmed)), nil
}

func canonicalExtendsPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	return abs
}

func mergeUniqueStrings(base, extra []string) []string {
	if len(base) == 0 && len(extra) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range extra {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Validate verifies configuration invariants and constraints.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config cannot be nil")
	}
	if c.Version != DefaultVersion {
		return fmt.Errorf("unsupported config version %d: expected %d", c.Version, DefaultVersion)
	}

	profile := strings.ToLower(strings.TrimSpace(c.Security.Profile))
	switch profile {
	case "", "guarded", "strict", "observe":
	default:
		return fmt.Errorf("invalid security.profile %q: must be \"guarded\", \"strict\", or \"observe\"", c.Security.Profile)
	}

	nsMode := strings.ToLower(strings.TrimSpace(c.Security.NamespacePrefixMode))
	switch nsMode {
	case "", "auto", "always", "never", "true", "false":
	default:
		return fmt.Errorf("invalid security.namespace_prefix %q: must be boolean or \"auto\"|\"always\"|\"never\"", c.Security.NamespacePrefixMode)
	}

	switch c.Security.DefaultAction {
	case DefaultActionDeny, DefaultActionAllow:
	default:
		return fmt.Errorf("invalid security.default_action %q: must be %q or %q", c.Security.DefaultAction, DefaultActionDeny, DefaultActionAllow)
	}

	if c.Security.MaxFrameBytes <= 0 {
		return fmt.Errorf("invalid security.max_frame_bytes %d: must be > 0", c.Security.MaxFrameBytes)
	}
	if c.Security.MaxResponseBytes <= 0 {
		return fmt.Errorf("invalid security.max_response_bytes %d: must be > 0", c.Security.MaxResponseBytes)
	}
	if c.Security.MaxJSONDepth <= 0 {
		return fmt.Errorf("invalid security.max_json_depth %d: must be > 0", c.Security.MaxJSONDepth)
	}
	if c.Security.TaintPolicy.TTLSec < 0 {
		return fmt.Errorf("invalid security.taint_policy.ttl_sec %d: must be >= 0", c.Security.TaintPolicy.TTLSec)
	}
	if c.Daemon.IdleTimeoutSec < 0 {
		return fmt.Errorf("invalid daemon.idle_timeout_sec %d: must be >= 0", c.Daemon.IdleTimeoutSec)
	}
	if c.Daemon.HitlNoSubFailFastMs < 0 {
		return fmt.Errorf("invalid daemon.hitl_no_sub_fail_fast_ms %d: must be >= 0", c.Daemon.HitlNoSubFailFastMs)
	}
	if c.Security.ClassifierHook.TimeoutMs < 0 {
		return fmt.Errorf("invalid security.classifier_hook.timeout_ms %d: must be >= 0", c.Security.ClassifierHook.TimeoutMs)
	}
	classifierMode := strings.ToLower(strings.TrimSpace(c.Security.ClassifierHook.Mode))
	switch classifierMode {
	case "", "heuristic", "contextual", "webhook":
	default:
		return fmt.Errorf("invalid security.classifier_hook.mode %q: must be \"heuristic\", \"contextual\", or \"webhook\"", c.Security.ClassifierHook.Mode)
	}
	classifierEndpoint := strings.TrimSpace(c.Security.ClassifierHook.Endpoint)
	if (classifierMode == "heuristic" || classifierMode == "contextual") && classifierEndpoint != "" {
		return fmt.Errorf("invalid security.classifier_hook: mode %q cannot be combined with non-empty endpoint", classifierMode)
	}
	if c.Security.ClassifierHook.Enabled && classifierMode == "webhook" && classifierEndpoint == "" {
		return errors.New("invalid security.classifier_hook: mode \"webhook\" requires non-empty endpoint when enabled")
	}
	if classifierEndpoint != "" {
		u, err := url.Parse(classifierEndpoint)
		if err != nil {
			return fmt.Errorf("invalid security.classifier_hook.endpoint %q: %w", c.Security.ClassifierHook.Endpoint, err)
		}
		if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" {
			return fmt.Errorf("invalid security.classifier_hook.endpoint %q: must use http or https scheme with non-empty host", c.Security.ClassifierHook.Endpoint)
		}
	}

	for _, origin := range c.Daemon.AllowedOrigins {
		if err := ValidateOriginEntry(origin); err != nil {
			return fmt.Errorf("invalid daemon.allowed_origins entry %q: %w", origin, err)
		}
	}
	if err := validateConfigSecretOrHeaderValue("daemon.mcp_auth_token", c.Daemon.MCPAuthToken); err != nil {
		return err
	}

	if c.Observability.AuditLowRiskFlushMs < 0 {
		return fmt.Errorf("invalid observability.audit_low_risk_flush_ms %d: must be >= 0", c.Observability.AuditLowRiskFlushMs)
	}
	if c.Observability.AuditRotateMaxRows < 0 {
		return fmt.Errorf("invalid observability.audit_rotate_max_rows %d: must be >= 0", c.Observability.AuditRotateMaxRows)
	}
	if c.Observability.OtelRingBufferBytes < 0 {
		return fmt.Errorf("invalid observability.otel_ring_buffer_bytes %d: must be >= 0", c.Observability.OtelRingBufferBytes)
	}
	if err := validateConfigHeaderMap("observability.otel_headers", c.Observability.OtelHeaders); err != nil {
		return err
	}
	if c.Observability.WebhookAlerts.TimeoutMs < 0 {
		return fmt.Errorf("invalid observability.webhook_alerts.timeout_ms %d: must be >= 0", c.Observability.WebhookAlerts.TimeoutMs)
	}
	if err := validateConfigHeaderMap("observability.webhook_alerts.headers", c.Observability.WebhookAlerts.Headers); err != nil {
		return err
	}
	if err := validateConfigSecretOrHeaderValue("observability.webhook_alerts.secret", c.Observability.WebhookAlerts.Secret); err != nil {
		return err
	}
	if c.Observability.WebhookAlerts.Enabled {
		endpoint := strings.TrimSpace(c.Observability.WebhookAlerts.Endpoint)
		if endpoint == "" {
			return errors.New("invalid observability.webhook_alerts.endpoint: must be non-empty when webhook_alerts.enabled is true")
		}
		if _, err := protocol.ValidateSSRFURLStatic(endpoint, c.Observability.WebhookAlerts.AllowPrivate); err != nil {
			return fmt.Errorf("invalid observability.webhook_alerts.endpoint %q: %w", c.Observability.WebhookAlerts.Endpoint, err)
		}
		for i, ev := range c.Observability.WebhookAlerts.Events {
			trimmed := strings.TrimSpace(ev)
			switch trimmed {
			case "KILL_SWITCH", "DRIFT_BLOCKED", "POISON_DETECTED", "SECRET_LEAK_ATTEMPT", "HITL_REQUIRED":
			default:
				return fmt.Errorf("invalid observability.webhook_alerts.events[%d] %q: must be one of KILL_SWITCH, DRIFT_BLOCKED, POISON_DETECTED, SECRET_LEAK_ATTEMPT, HITL_REQUIRED", i, ev)
			}
		}
	}

	if trimmedSync := strings.TrimSpace(c.Observability.SQLiteSynchronous); trimmedSync != "" {
		normSync := strings.ToUpper(trimmedSync)
		switch normSync {
		case "NORMAL", "FULL":
			c.Observability.SQLiteSynchronous = normSync
		default:
			return fmt.Errorf("invalid observability.sqlite_synchronous %q: must be \"NORMAL\" or \"FULL\"", c.Observability.SQLiteSynchronous)
		}
	}

	for id, srv := range c.Servers {
		if strings.TrimSpace(id) == "" {
			return errors.New("server id cannot be empty")
		}
		transport := srv.Transport
		if transport == "" {
			transport = "stdio"
		}
		switch transport {
		case "stdio":
		case "streamable-http":
			if strings.TrimSpace(srv.UpstreamURL) == "" {
				return fmt.Errorf("server %q: streamable-http requires non-empty upstream_url", id)
			}
			u, err := url.Parse(srv.UpstreamURL)
			if err != nil {
				return fmt.Errorf("server %q: invalid upstream_url %q: %w", id, srv.UpstreamURL, err)
			}
			if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("server %q: upstream_url %q must use http or https scheme with host", id, srv.UpstreamURL)
			}
		default:
			return fmt.Errorf("server %q: invalid transport %q (expected \"stdio\" or \"streamable-http\")", id, srv.Transport)
		}

		if srv.TimeoutMs < 0 {
			return fmt.Errorf("server %q: invalid timeout_ms %d: must be >= 0", id, srv.TimeoutMs)
		}
		if srv.StreamTimeoutMs < 0 {
			return fmt.Errorf("server %q: invalid stream_timeout_ms %d: must be >= 0", id, srv.StreamTimeoutMs)
		}
		if srv.MaxRedirects < 0 {
			return fmt.Errorf("server %q: invalid max_redirects %d: must be >= 0", id, srv.MaxRedirects)
		}
		for i, rawCIDR := range srv.AllowedUpstreamCIDRs {
			trimmed := strings.TrimSpace(rawCIDR)
			if trimmed == "" {
				return fmt.Errorf("server %q: allowed_upstream_cidrs[%d] cannot be empty", id, i)
			}
			if _, err := netip.ParsePrefix(trimmed); err != nil {
				return fmt.Errorf("server %q: invalid allowed_upstream_cidrs[%d] %q: %w", id, i, rawCIDR, err)
			}
		}
		for i, rawHost := range srv.AllowedUpstreamHosts {
			if err := validateAllowedUpstreamHost(rawHost); err != nil {
				return fmt.Errorf("server %q: invalid allowed_upstream_hosts[%d] %q: %w", id, i, rawHost, err)
			}
		}

		if err := validateReverseRequestAction(srv.ReverseRequests.Sampling); err != nil {
			return fmt.Errorf("server %q: reverse_requests.sampling: %w", id, err)
		}
		if err := validateReverseRequestAction(srv.ReverseRequests.Elicitation); err != nil {
			return fmt.Errorf("server %q: reverse_requests.elicitation: %w", id, err)
		}

		if srv.Sandbox.Mode != "" {
			switch srv.Sandbox.Mode {
			case "os", "docker", "none":
			default:
				return fmt.Errorf("server %q: invalid sandbox.mode %q (expected \"os\", \"docker\", or \"none\")", id, srv.Sandbox.Mode)
			}
		}
		if srv.Sandbox.RequireDirIsolation && srv.Sandbox.EnableSeatbelt != nil && !*srv.Sandbox.EnableSeatbelt {
			return fmt.Errorf("server %q: sandbox.enable_seatbelt cannot be false when sandbox.require_dir_isolation is true", id)
		}
		if srv.Sandbox.MemoryLimitMB < 0 {
			return fmt.Errorf("server %q: invalid sandbox.memory_limit_mb %d: must be >= 0", id, srv.Sandbox.MemoryLimitMB)
		}
		if srv.Sandbox.DockerOptions.User != "" {
			if strings.TrimSpace(srv.Sandbox.DockerOptions.User) == "" || hasControlOrSpace(srv.Sandbox.DockerOptions.User) {
				return fmt.Errorf("server %q: invalid sandbox.docker_options.user %q: must be non-empty without whitespace or control characters", id, srv.Sandbox.DockerOptions.User)
			}
		}

		if srv.Sandbox.DockerOptions.NanoCPUs < 0 {
			return fmt.Errorf("server %q: invalid sandbox.docker_options.nano_cpus %d: must be >= 0", id, srv.Sandbox.DockerOptions.NanoCPUs)
		}
		if srv.Sandbox.DockerOptions.CPUs < 0 || math.IsNaN(srv.Sandbox.DockerOptions.CPUs) || math.IsInf(srv.Sandbox.DockerOptions.CPUs, 0) {
			return fmt.Errorf("server %q: invalid sandbox.docker_options.cpus %v: must be finite and >= 0", id, srv.Sandbox.DockerOptions.CPUs)
		}
		if srv.Sandbox.DockerOptions.MemorySwap < 0 {
			return fmt.Errorf("server %q: invalid sandbox.docker_options.memory_swap %d: must be >= 0", id, srv.Sandbox.DockerOptions.MemorySwap)
		}
		if srv.Sandbox.DockerOptions.NofileLimit < 0 {
			return fmt.Errorf("server %q: invalid sandbox.docker_options.nofile_limit %d: must be >= 0", id, srv.Sandbox.DockerOptions.NofileLimit)
		}
		if len(srv.Sandbox.DockerOptions.AllowedRoots) > 0 && len(c.Security.AllowedWorkspaceRoots) > 0 {
			if err := validateDockerAllowedRootsSubset(srv.Sandbox.DockerOptions.AllowedRoots, c.Security.AllowedWorkspaceRoots); err != nil {
				return fmt.Errorf("server %q: sandbox.docker_options.allowed_roots: %w", id, err)
			}
		}

		for idx, tool := range srv.AllowTools {
			if strings.TrimSpace(tool.Name) == "" {
				return fmt.Errorf("server %q: allow_tools[%d].name cannot be empty", id, idx)
			}
			if tool.RiskLevel != "" {
				switch tool.RiskLevel {
				case "low", "medium", "high", "critical":
				default:
					return fmt.Errorf("server %q: allow_tools[%d].risk_level %q is invalid (expected \"low\", \"medium\", \"high\", or \"critical\")", id, idx, tool.RiskLevel)
				}
			}
		}

		for idx, res := range srv.AllowResources {
			if res.RiskLevel != "" {
				switch res.RiskLevel {
				case "low", "medium", "high", "critical":
				default:
					return fmt.Errorf("server %q: allow_resources[%d].risk_level %q is invalid (expected \"low\", \"medium\", \"high\", or \"critical\")", id, idx, res.RiskLevel)
				}
			}
		}

		for idx, prompt := range srv.AllowPrompts {
			if strings.TrimSpace(prompt.Name) == "" {
				return fmt.Errorf("server %q: allow_prompts[%d].name cannot be empty", id, idx)
			}
			if prompt.RiskLevel != "" {
				switch prompt.RiskLevel {
				case "low", "medium", "high", "critical":
				default:
					return fmt.Errorf("server %q: allow_prompts[%d].risk_level %q is invalid (expected \"low\", \"medium\", \"high\", or \"critical\")", id, idx, prompt.RiskLevel)
				}
			}
		}

		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(srv.AuthBearerSecret)), "op://") {
			return fmt.Errorf("server %q: auth_bearer_secret must not use op:// URI directly; reference an injected_secrets key or env:VAR_NAME", id)
		}

		if len(srv.UpstreamHeaders) > 0 {
			hdrKeys := make([]string, 0, len(srv.UpstreamHeaders))
			for k := range srv.UpstreamHeaders {
				hdrKeys = append(hdrKeys, k)
			}
			slices.Sort(hdrKeys)
			for _, k := range hdrKeys {
				if strings.TrimSpace(k) == "" || hasHeaderKeyControlOrSpace(k) {
					return fmt.Errorf("server %q: upstream_headers key %q must be non-empty without whitespace or control characters", id, k)
				}
				v := srv.UpstreamHeaders[k]
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "op://") {
					return fmt.Errorf("server %q: upstream_headers[%q] must not use op:// URI directly; use static value or env:VAR_NAME", id, k)
				}
				if strings.ContainsAny(v, "\r\n\x00") {
					return fmt.Errorf("server %q: upstream_headers[%q] must not contain CR, LF, or NUL", id, k)
				}
			}
		}
	}

	return nil
}

func validateDockerAllowedRootsSubset(dockerRoots, workspaceRoots []string) error {
	for i, dr := range dockerRoots {
		if strings.TrimSpace(dr) == "" {
			return fmt.Errorf("entry [%d] cannot be empty", i)
		}
		matched := false
		for _, wr := range workspaceRoots {
			if strings.TrimSpace(wr) == "" {
				continue
			}
			if isConfigRootContained(dr, wr) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("root %q must be within security.allowed_workspace_roots", dr)
		}
	}
	return nil
}

func isConfigRootContained(candidate, base string) bool {
	candNorm, candWin := normalizeConfigRootPath(candidate)
	baseNorm, baseWin := normalizeConfigRootPath(base)
	if candNorm == "" || baseNorm == "" || candWin != baseWin {
		return false
	}
	if candNorm == baseNorm {
		return true
	}
	if baseWin {
		// Windows drive root looks like "c:/"
		if strings.HasSuffix(baseNorm, ":/") {
			return strings.HasPrefix(candNorm, baseNorm)
		}
		return strings.HasPrefix(candNorm, baseNorm+"/")
	}
	if baseNorm == "/" {
		return strings.HasPrefix(candNorm, "/")
	}
	return strings.HasPrefix(candNorm, baseNorm+"/")
}

func normalizeConfigRootPath(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if len(s) >= 2 && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) && s[1] == ':' {
		s = strings.ReplaceAll(s, "\\", "/")
		drive := strings.ToLower(s[:2])
		rest := s[2:]
		if rest == "" || rest[0] != '/' {
			rest = "/" + rest
		}
		cleaned := path.Clean(rest)
		if cleaned == "/" {
			return drive + "/", true
		}
		return drive + strings.ToLower(cleaned), true
	}
	return path.Clean(s), false
}

func hasHeaderKeyControlOrSpace(s string) bool {
	return hasControlOrSpace(s)
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if r == 0 || r == '\r' || r == '\n' || unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func validateAllowedUpstreamHost(raw string) error {
	if raw == "" || strings.TrimSpace(raw) != raw || hasControlOrSpace(raw) {
		return errors.New("host cannot be empty or contain whitespace or control characters")
	}
	if strings.Contains(raw, "*") {
		return errors.New("wildcard hosts are forbidden")
	}
	if strings.ContainsAny(raw, "/?#@[]") {
		return errors.New("host must not contain scheme, path, query, fragment, brackets, or userinfo")
	}
	trimmed := strings.TrimSuffix(raw, ".")
	if trimmed == "" {
		return errors.New("host cannot be empty")
	}
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		if ip.Zone() != "" {
			return errors.New("host IP must not include zone")
		}
		return nil
	}
	if strings.Contains(trimmed, ":") {
		return errors.New("host must not include port")
	}
	if len(trimmed) > 253 || strings.HasPrefix(trimmed, ".") || strings.Contains(trimmed, "..") {
		return errors.New("invalid hostname syntax")
	}
	labels := strings.Split(trimmed, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("invalid hostname label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("hostname label cannot start or end with '-'")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return errors.New("hostname contains invalid characters")
			}
		}
	}
	return nil
}

func isValidConfigEnvVarName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
				return false
			}
		} else {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
				return false
			}
		}
	}
	return true
}

func validateConfigSecretOrHeaderValue(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(trimmed), "op://") {
		return fmt.Errorf("invalid %s: must not use op:// URI directly; use static value or env:VAR_NAME", field)
	}
	if strings.ContainsAny(raw, "\r\n\x00") {
		return fmt.Errorf("invalid %s: must not contain CR, LF, or NUL", field)
	}
	if envVar, isEnv := strings.CutPrefix(trimmed, "env:"); isEnv {
		if !isValidConfigEnvVarName(envVar) {
			return fmt.Errorf("invalid %s: invalid env: variable name %q", field, envVar)
		}
	}
	return nil
}

func validateConfigHeaderMap(field string, headers map[string]string) error {
	if len(headers) == 0 {
		return nil
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if strings.TrimSpace(k) == "" || hasHeaderKeyControlOrSpace(k) {
			return fmt.Errorf("invalid %s key %q: must be non-empty without whitespace or control characters", field, k)
		}
		if err := validateConfigSecretOrHeaderValue(fmt.Sprintf("%s[%q]", field, k), headers[k]); err != nil {
			return err
		}
	}
	return nil
}

// ResolveConfigEnvValue resolves a static configuration value or an env:VAR_NAME
// reference, failing closed when the referenced environment variable is unset or empty.
func ResolveConfigEnvValue(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(trimmed), "op://") {
		return "", errors.New("op:// references are unsupported; use env:VAR_NAME")
	}
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", errors.New("value must not contain CR, LF, or NUL")
	}
	if envVar, isEnv := strings.CutPrefix(trimmed, "env:"); isEnv {
		if !isValidConfigEnvVarName(envVar) {
			return "", fmt.Errorf("invalid env: variable name %q", envVar)
		}
		val, ok := os.LookupEnv(envVar)
		if !ok || val == "" {
			return "", fmt.Errorf("environment variable %q is unset or empty", envVar)
		}
		if strings.ContainsAny(val, "\r\n\x00") {
			return "", fmt.Errorf("environment variable %q contains CR, LF, or NUL", envVar)
		}
		return val, nil
	}
	return raw, nil
}

// ResolveConfigHeaders resolves all values in a configuration header map using ResolveConfigEnvValue.
func ResolveConfigHeaders(field string, headers map[string]string) (map[string]string, error) {
	if len(headers) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	resolved := make(map[string]string, len(keys))
	for _, k := range keys {
		if strings.TrimSpace(k) == "" || hasHeaderKeyControlOrSpace(k) {
			return nil, fmt.Errorf("invalid %s key %q: must be non-empty without whitespace or control characters", field, k)
		}
		val, err := ResolveConfigEnvValue(headers[k])
		if err != nil {
			return nil, fmt.Errorf("%s[%q]: %w", field, k, err)
		}
		resolved[k] = val
	}
	return resolved, nil
}

func validateReverseRequestAction(action string) error {
	if action == "" {
		return nil
	}
	switch action {
	case "deny", "hitl":
		return nil
	default:
		return fmt.Errorf("invalid action %q (expected \"deny\" or \"hitl\")", action)
	}
}

// ValidateOriginEntry validates a single entry in daemon.allowed_origins.
// Allowed forms:
//   - http://<host>[:port] or https://<host>[:port] (explicit host, no wildcards/paths/queries/fragments/userinfo)
//   - chrome-extension://<id> (non-empty ASCII alphanumeric/underscore/hyphen id)
func ValidateOriginEntry(origin string) error {
	if origin == "" || strings.TrimSpace(origin) != origin {
		return errors.New("origin cannot be empty or have surrounding whitespace")
	}
	if strings.EqualFold(origin, "null") {
		return errors.New("origin \"null\" is forbidden")
	}
	if origin == "*" || strings.Contains(origin, "*") {
		return errors.New("wildcard origins are forbidden")
	}
	if strings.ContainsAny(origin, "?#@") {
		return errors.New("origin must not contain query, fragment, or userinfo")
	}

	u, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("parse origin: %w", err)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("origin must not contain userinfo, query, or fragment")
	}
	if u.Path != "" {
		return errors.New("origin must not contain a path or trailing slash")
	}

	switch {
	case strings.HasPrefix(origin, "http://"), strings.HasPrefix(origin, "https://"):
		if u.Host == "" {
			return errors.New("origin host cannot be empty")
		}
		if strings.HasSuffix(u.Host, ":") {
			return errors.New("origin port cannot be empty")
		}
		if port := u.Port(); port != "" {
			p, err := strconv.Atoi(port)
			if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
				return fmt.Errorf("invalid origin port %q", port)
			}
		}
		host := u.Hostname()
		if !isValidOriginHost(host) {
			return fmt.Errorf("invalid origin host %q", host)
		}
		return nil

	case strings.HasPrefix(origin, "chrome-extension://"):
		id := u.Host
		if id == "" || origin != "chrome-extension://"+id {
			return errors.New("invalid chrome-extension origin")
		}
		if !isValidExtensionID(id) {
			return fmt.Errorf("invalid chrome-extension id %q", id)
		}
		return nil

	default:
		return fmt.Errorf("unsupported origin scheme in %q", origin)
	}
}

func isValidOriginHost(host string) bool {
	if host == "" {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func isValidExtensionID(id string) bool {
	if len(id) == 0 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ResolveStateDir resolves the runtime state directory in priority order:
// 1. explicit override flag
// 2. WARDCAGE_STATE_DIR environment variable
// 3. ~/.wardcage
func ResolveStateDir(override string) (string, error) {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return filepath.Clean(trimmed), nil
	}
	if envDir := strings.TrimSpace(os.Getenv(EnvStateDir)); envDir != "" {
		return filepath.Clean(envDir), nil
	}
	home, herr := os.UserHomeDir()
	if herr != nil {
		return "", fmt.Errorf("resolve home directory: %w", herr)
	}
	return filepath.Join(home, ".wardcage"), nil
}

// ResolveSQLitePath resolves the SQLite ledger database path.
// When cfg uses the default SQLite path (or is nil / empty) and stateDir is non-empty,
// it places ledger.db inside stateDir so isolated --state-dir runs never touch ~/.wardcage/ledger.db.
// When stateDir is empty and default SQLite path is used, it resolves via ResolveStateDir("").
func ResolveSQLitePath(cfg *Config, stateDir string) (string, error) {
	rawPath := ""
	if cfg != nil {
		rawPath = strings.TrimSpace(cfg.Observability.SQLitePath)
	}
	trimmedStateDir := strings.TrimSpace(stateDir)
	if (rawPath == "" || rawPath == DefaultSQLitePath) && trimmedStateDir != "" {
		return filepath.Join(filepath.Clean(trimmedStateDir), "ledger.db"), nil
	}
	if rawPath == "" {
		rawPath = DefaultSQLitePath
	}
	if rawPath == DefaultSQLitePath && trimmedStateDir == "" {
		resolvedDir, err := ResolveStateDir("")
		if err != nil {
			return "", fmt.Errorf("resolve state directory for sqlite_path: %w", err)
		}
		return filepath.Join(resolvedDir, "ledger.db"), nil
	}
	if rawPath == "~" || strings.HasPrefix(rawPath, "~/") || strings.HasPrefix(rawPath, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory for sqlite_path: %w", err)
		}
		if rawPath == "~" {
			return filepath.Clean(home), nil
		}
		return filepath.Clean(filepath.Join(home, rawPath[2:])), nil
	}
	return filepath.Clean(rawPath), nil
}
