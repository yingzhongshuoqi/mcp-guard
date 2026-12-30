package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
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
	DefaultClassifierTimeoutMs = 150
	DefaultSQLitePath          = "~/.wardcage/ledger.db"
	DefaultSQLiteSynchronous   = "NORMAL"
	DefaultAuditLowRiskFlushMs = 10
	DefaultOtelRingBufferBytes = 4194304 // 4 MiB
	MaxOtelRingBufferBytes     = 8388608 // 8 MiB
	DefaultServerTimeoutMs     = 5000
	EnvStateDir                = "WARDCAGE_STATE_DIR"
	LegacyEnvStateDir          = "MCP_GUARD_STATE_DIR"
)

type Config struct {
	Version       int                     `yaml:"version"`
	Daemon        DaemonConfig            `yaml:"daemon"`
	Security      SecurityConfig          `yaml:"security"`
	Observability ObservabilityConfig     `yaml:"observability"`
	Servers       map[string]ServerConfig `yaml:"servers"`
}

type DaemonConfig struct {
	Listen         string   `yaml:"listen"`           // default "127.0.0.1:8787"
	StrictDaemon   bool     `yaml:"strict_daemon"`    // default true
	WriteTokenFile bool     `yaml:"write_token_file"` // default false
	HitlTimeoutSec int      `yaml:"hitl_timeout_sec"` // default 60
	AllowedOrigins []string `yaml:"allowed_origins"`  // default ["http://127.0.0.1:<port>", "http://localhost:<port>"] derived dynamically when empty
	StateDir       string   `yaml:"state_dir,omitempty"`
}

type SecurityConfig struct {
	DefaultAction         string               `yaml:"default_action"`     // default "deny"
	MaxFrameBytes         int                  `yaml:"max_frame_bytes"`    // default 4194304 (4 MiB)
	MaxResponseBytes      int                  `yaml:"max_response_bytes"` // default 1048576 (1 MiB)
	MaxJSONDepth          int                  `yaml:"max_json_depth"`     // default 64
	NamespacePrefix       bool                 `yaml:"namespace_prefix"`   // default true
	AllowedWorkspaceRoots []string             `yaml:"allowed_workspace_roots"`
	ClassifierHook        ClassifierHookConfig `yaml:"classifier_hook"`
	TaintPolicy           TaintPolicyConfig    `yaml:"taint_policy"`
}

type ClassifierHookConfig struct {
	Enabled   bool   `yaml:"enabled"`            // default false
	TimeoutMs int    `yaml:"timeout_ms"`         // default 150
	Endpoint  string `yaml:"endpoint,omitempty"` // optional webhook URL
	Mode      string `yaml:"mode,omitempty"`     // "" / "heuristic" (default) | "webhook"
}

type TaintPolicyConfig struct {
	BlockTagsWhenTainted       []string `yaml:"block_tags_when_tainted"`
	RequireHitlTagsWhenTainted []string `yaml:"require_hitl_tags_when_tainted"`
}

type ObservabilityConfig struct {
	SQLitePath          string `yaml:"sqlite_path"`             // default "~/.wardcage/ledger.db"
	SQLiteSynchronous   string `yaml:"sqlite_synchronous"`      // default "NORMAL"
	AuditLowRiskFlushMs int    `yaml:"audit_low_risk_flush_ms"` // default 10
	OtelEndpoint        string `yaml:"otel_endpoint"`
	OtelRingBufferBytes int    `yaml:"otel_ring_buffer_bytes"` // default 4194304
}

type ServerConfig struct {
	Transport            string                `yaml:"transport"` // "stdio" | "streamable-http"
	UpstreamURL          string                `yaml:"upstream_url"`
	AllowPrivateUpstream bool                  `yaml:"allow_private_upstream"` // default false
	TrustOnFirstUse      bool                  `yaml:"trust_on_first_use"`     // default false
	TimeoutMs            int                   `yaml:"timeout_ms"`             // default 5000
	UntrustedSource      bool                  `yaml:"untrusted_source"`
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
	Mode          string              `yaml:"mode"` // "os" | "docker" | "none"
	DockerOptions DockerOptionsConfig `yaml:"docker_options"`
}

type DockerOptionsConfig struct {
	Image          string `yaml:"image,omitempty"`
	Network        string `yaml:"network"`
	ReadOnlyRoot   bool   `yaml:"read_only_root"`
	ReadOnly       bool   `yaml:"read_only"`
	MemoryMB       int    `yaml:"memory_mb"`
	Memory         string `yaml:"memory"`
	PidsLimit      int    `yaml:"pids_limit"`
	ContainerReuse string `yaml:"container_reuse"`
}

type AllowToolConfig struct {
	Name            string         `yaml:"name"`
	RiskLevel       string         `yaml:"risk_level"`
	Tags            []string       `yaml:"tags"`
	RequireHitl     bool           `yaml:"require_hitl"`
	PathArgFields   []string       `yaml:"path_arg_fields"`
	PathPrefixes    []string       `yaml:"path_prefixes"`
	CelCondition    string         `yaml:"cel_condition"`
	SchemaOverrides map[string]any `yaml:"schema_overrides,omitempty"`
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

// Load reads a YAML configuration file, overlays it onto DefaultConfig(),
// applies per-server defaults, and validates the resulting configuration.
func Load(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("config path cannot be empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if cfg.Servers == nil {
		cfg.Servers = make(map[string]ServerConfig)
	}

	for id, srv := range cfg.Servers {
		if srv.Transport == "" {
			srv.Transport = "stdio"
		}
		if srv.TimeoutMs == 0 {
			srv.TimeoutMs = DefaultServerTimeoutMs
		}
		cfg.Servers[id] = srv
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate verifies configuration invariants and constraints.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config cannot be nil")
	}
	if c.Version != DefaultVersion {
		return fmt.Errorf("unsupported config version %d: expected %d", c.Version, DefaultVersion)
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
	if c.Security.ClassifierHook.TimeoutMs < 0 {
		return fmt.Errorf("invalid security.classifier_hook.timeout_ms %d: must be >= 0", c.Security.ClassifierHook.TimeoutMs)
	}
	classifierMode := strings.ToLower(strings.TrimSpace(c.Security.ClassifierHook.Mode))
	switch classifierMode {
	case "", "heuristic", "webhook":
	default:
		return fmt.Errorf("invalid security.classifier_hook.mode %q: must be \"heuristic\" or \"webhook\"", c.Security.ClassifierHook.Mode)
	}
	classifierEndpoint := strings.TrimSpace(c.Security.ClassifierHook.Endpoint)
	if classifierMode == "heuristic" && classifierEndpoint != "" {
		return errors.New("invalid security.classifier_hook: mode \"heuristic\" cannot be combined with non-empty endpoint")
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

	if c.Observability.AuditLowRiskFlushMs < 0 {
		return fmt.Errorf("invalid observability.audit_low_risk_flush_ms %d: must be >= 0", c.Observability.AuditLowRiskFlushMs)
	}
	if c.Observability.OtelRingBufferBytes < 0 {
		return fmt.Errorf("invalid observability.otel_ring_buffer_bytes %d: must be >= 0", c.Observability.OtelRingBufferBytes)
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

func hasHeaderKeyControlOrSpace(s string) bool {
	for _, r := range s {
		if r == 0 || r == '\r' || r == '\n' || unicode.IsSpace(r) {
			return true
		}
	}
	return false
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
// 2. WARDCAGE_STATE_DIR environment variable (falling back to MCP_GUARD_STATE_DIR)
// 3. ~/.wardcage (falling back to existing ~/.mcp-guard directory if ~/.wardcage does not exist)
func ResolveStateDir(override string) (string, error) {
	dir, _, _, err := ResolveStateDirWithCompat(override)
	return dir, err
}

// ResolveStateDirWithCompat resolves the runtime state directory and reports whether
// a legacy ~/.mcp-guard directory was used as fallback (along with a bilingual migration hint).
func ResolveStateDirWithCompat(override string) (dir string, usedLegacyDir bool, migrationHint string, err error) {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return filepath.Clean(trimmed), false, "", nil
	}
	if envDir, _ := protocol.GetenvCompat(EnvStateDir, LegacyEnvStateDir); strings.TrimSpace(envDir) != "" {
		return filepath.Clean(envDir), false, "", nil
	}
	home, herr := os.UserHomeDir()
	if herr != nil {
		return "", false, "", fmt.Errorf("resolve home directory: %w", herr)
	}
	defaultDir := filepath.Join(home, ".wardcage")
	if _, serr := os.Stat(defaultDir); serr == nil {
		return defaultDir, false, "", nil
	} else if !errors.Is(serr, os.ErrNotExist) {
		return defaultDir, false, "", nil
	}

	legacyDir := filepath.Join(home, ".mcp-guard")
	if info, lerr := os.Stat(legacyDir); lerr == nil && info.IsDir() {
		hint := fmt.Sprintf(
			"[wardcage] 迁移提示 / migration hint: 检测到旧版状态目录 %q（%q 尚不存在），正兼容使用旧目录；请停止进程后手动迁移重命名至 %q (legacy state dir %q detected while %q is absent; migrate to %q after stopping processes).",
			legacyDir, defaultDir, defaultDir, legacyDir, defaultDir, defaultDir,
		)
		return legacyDir, true, hint, nil
	}
	return defaultDir, false, "", nil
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
