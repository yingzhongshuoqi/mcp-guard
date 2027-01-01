package policy

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
)

// DefaultTestHelperEnvAllowlist lists explicit Go test-helper environment variables
// preserved when launching child STDIO test subprocesses so existing mock harnesses
// function under clean-room environment isolation.
var DefaultTestHelperEnvAllowlist = []string{
	"GO_WANT_HELPER_PROCESS",
	"MCP_HELPER_MODE",
	"WARDCAGE_CLI_TEST_HELPER",
	"WARDCAGE_TESTUTIL_STDIO_HELPER",
	"WARDCAGE_TESTUTIL_STDIO_OPTS",
	"WARDCAGE_M0_ACC_HELPER",
	"WARDCAGE_M0_ACC_STATE_DIR",
	"WARDCAGE_M0_ACC_BIN_PATH",
	"WARDCAGE_M0_ACC_RESULT_PREFIX",
}

var windowsEssentialEnvKeys = []string{
	"SYSTEMROOT",
	"COMSPEC",
	"WINDIR",
	"PATHEXT",
	"TEMP",
	"TMP",
	"SystemDrive",
	"ProgramFiles",
	"ProgramFiles(x86)",
	"CommonProgramFiles",
}

var windowsAppDataAndCAKeys = []string{
	"APPDATA",
	"LOCALAPPDATA",
	"ProgramData",
	"HOMEDRIVE",
	"HOMEPATH",
	"NODE_EXTRA_CA_CERTS",
}

var unixSafeRuntimeEnvKeys = []string{
	"XDG_CACHE_HOME",
	"NPM_CONFIG_CACHE",
	"UV_CACHE_DIR",
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"NO_PROXY",
	"SSL_CERT_FILE",
}

// EnvOptions configures isolated child environment construction for a single MCP server.
type EnvOptions struct {
	ServerID             string
	Config               *config.Config
	StateDir             string
	IsolatedHome         string
	ExplicitEnv          []string
	PassthroughAllowlist []string
	IsolateAppData       bool
	LookupEnv            func(string) (string, bool)
}

// IsEnvPlaceholder reports whether val is an unresolved client environment placeholder
// such as "${env:VAR}", "${input:token}", "${VAR}", or "$VAR".
func IsEnvPlaceholder(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "${") && strings.HasSuffix(trimmed, "}") && len(trimmed) > 3 {
		return true
	}
	if strings.HasPrefix(trimmed, "$") && len(trimmed) >= 2 && isEnvIdentifier(trimmed[1:]) {
		return true
	}
	return false
}

func isEnvIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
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

func looksLikeSecretValue(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || IsEnvPlaceholder(trimmed) {
		return false
	}
	for _, pat := range getStandardSecretPatterns() {
		if !shouldScanSecretRule(pat.ruleID, trimmed) {
			continue
		}
		locs := pat.regex().FindAllStringIndex(trimmed, -1)
		for _, loc := range locs {
			if !isBenignSecretMatch(pat.ruleID, trimmed[loc[0]:loc[1]]) {
				return true
			}
		}
	}
	if strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil && u != nil && u.User != nil {
			if _, hasPass := u.User.Password(); hasPass {
				return true
			}
		}
	}
	return false
}

// ResolveServerSecrets resolves injected_secrets exclusively for serverID.
// It returns resolved key=value pairs (with deterministic key order) and secret values
// of length >= 12 for outbound redaction.
func ResolveServerSecrets(cfg *config.Config, serverID string, lookupEnv func(string) (string, bool)) (resolved map[string]string, secretValues []string, err error) {
	resolved = make(map[string]string)
	if cfg == nil || serverID == "" {
		return resolved, nil, nil
	}
	srv, ok := cfg.Servers[serverID]
	if !ok || len(srv.InjectedSecrets) == 0 {
		return resolved, nil, nil
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}

	keys := make([]string, 0, len(srv.InjectedSecrets))
	for k := range srv.InjectedSecrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	seenSecrets := make(map[string]struct{})
	for _, envKey := range keys {
		if envKey == "" || strings.ContainsRune(envKey, '=') {
			return nil, nil, fmt.Errorf("server %q: invalid injected_secrets key %q", serverID, envKey)
		}
		spec := srv.InjectedSecrets[envKey]
		if spec == "" {
			return nil, nil, fmt.Errorf("server %q: injected_secrets[%q] cannot be empty", serverID, envKey)
		}

		var val string
		if strings.HasPrefix(spec, "env:") {
			hostVar := strings.TrimPrefix(spec, "env:")
			if hostVar == "" {
				return nil, nil, fmt.Errorf("server %q: injected_secrets[%q] has empty env: reference", serverID, envKey)
			}
			v, exists := lookupEnv(hostVar)
			if !exists {
				return nil, nil, fmt.Errorf("server %q: injected_secrets[%q] requires unset environment variable %q", serverID, envKey, hostVar)
			}
			val = v
		} else if strings.HasPrefix(spec, "op://") {
			return nil, nil, fmt.Errorf("server %q: injected_secrets[%q] uses unsupported op:// reference (use env:<VAR>)", serverID, envKey)
		} else {
			val = spec
		}

		resolved[envKey] = val
		if len(val) >= 12 {
			if _, dup := seenSecrets[val]; !dup {
				seenSecrets[val] = struct{}{}
				secretValues = append(secretValues, val)
			}
		}
	}

	return resolved, secretValues, nil
}

// BuildChildEnv builds a stripped, minimal environment slice for launching a child
// STDIO MCP server process. It NEVER copies os.Environ() wholesale, resolves
// injected_secrets strictly for opts.ServerID, isolates HOME/USERPROFILE, preserves
// safe OS runtime essentials and client_env_allowlist entries, and registers
// literal non-placeholder client_env_allowlist values for outbound redaction.
func BuildChildEnv(opts EnvOptions) (env []string, secretValues []string, err error) {
	lookupEnv := opts.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}

	envMap := make(map[string]string)

	// 1. Minimal baseline: PATH, isolated HOME/USERPROFILE, LANG, and OS runtime essentials.
	if pathVal, ok := lookupEnv("PATH"); ok && pathVal != "" {
		setEnvVar(envMap, "PATH", pathVal)
	}

	isolatedHome := ResolveIsolatedHome(opts)
	if err := ensureIsolatedHomeDir(isolatedHome); err != nil {
		return nil, nil, fmt.Errorf("prepare isolated home %q: %w", isolatedHome, err)
	}
	setEnvVar(envMap, "HOME", isolatedHome)
	if runtime.GOOS == "windows" {
		setEnvVar(envMap, "USERPROFILE", isolatedHome)
		for _, winKey := range windowsEssentialEnvKeys {
			if val, ok := lookupEnv(winKey); ok && val != "" {
				setEnvVar(envMap, winKey, val)
			}
		}
		if !opts.IsolateAppData {
			for _, winAppKey := range windowsAppDataAndCAKeys {
				if val, ok := lookupEnv(winAppKey); ok && val != "" && !looksLikeSecretValue(val) {
					setEnvVar(envMap, winAppKey, val)
				}
			}
		}
	} else {
		setEnvVar(envMap, "USERPROFILE", isolatedHome)
		for _, unixKey := range unixSafeRuntimeEnvKeys {
			if val, ok := lookupEnv(unixKey); ok && val != "" && !looksLikeSecretValue(val) {
				setEnvVar(envMap, unixKey, val)
			}
		}
	}

	if langVal, ok := lookupEnv("LANG"); ok && langVal != "" {
		setEnvVar(envMap, "LANG", langVal)
	} else {
		setEnvVar(envMap, "LANG", "C.UTF-8")
	}

	// 2. Explicit Go test-helper allowlist + caller PassthroughAllowlist + config passthrough_env.
	for _, key := range DefaultTestHelperEnvAllowlist {
		if val, ok := lookupEnv(key); ok {
			setEnvVar(envMap, key, val)
		}
	}

	var srv config.ServerConfig
	var hasServer bool
	if opts.Config != nil && opts.ServerID != "" {
		srv, hasServer = opts.Config.Servers[opts.ServerID]
	}

	passthroughKeys := make([]string, 0, len(opts.PassthroughAllowlist)+len(srv.PassthroughEnv))
	passthroughKeys = append(passthroughKeys, opts.PassthroughAllowlist...)
	if hasServer {
		passthroughKeys = append(passthroughKeys, srv.PassthroughEnv...)
	}

	for _, key := range passthroughKeys {
		key = strings.TrimSpace(key)
		if key == "" || strings.ContainsRune(key, '=') {
			continue
		}
		if isBlockedPassthroughEnvName(key) && (!hasServer || !isDeclaredInjectedSecret(srv, key)) {
			continue
		}
		if val, ok := lookupEnv(key); ok {
			setEnvVar(envMap, key, val)
		}
	}

	// 3. Explicit programmatic env overrides (e.g. from StdioOptions.Env in tests).
	explicitMap := make(map[string]string, len(opts.ExplicitEnv))
	for _, kv := range opts.ExplicitEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, nil, fmt.Errorf("invalid explicit env entry %q: expected KEY=VALUE", kv)
		}
		setEnvVar(envMap, k, v)
		setEnvVar(explicitMap, k, v)
	}

	// 4. Per-server injected_secrets (resolved exclusively for opts.ServerID).
	resolvedSecrets, secretValues, err := ResolveServerSecrets(opts.Config, opts.ServerID, lookupEnv)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range resolvedSecrets {
		setEnvVar(envMap, k, v)
	}

	seenSecrets := make(map[string]struct{}, len(secretValues))
	for _, s := range secretValues {
		seenSecrets[s] = struct{}{}
	}

	// 5. Per-server client_env_allowlist: forwards explicit client env keys (preserving
	// ${env:VAR}, ${input:...}, $VAR placeholders verbatim) and registers non-placeholder
	// literal values >= 12 bytes (or matching secret patterns) for outbound redaction.
	if hasServer && len(srv.ClientEnvAllowlist) > 0 {
		for _, key := range srv.ClientEnvAllowlist {
			key = strings.TrimSpace(key)
			if key == "" || strings.ContainsRune(key, '=') {
				continue
			}
			val, found := lookupInEnvMap(explicitMap, key)
			if !found {
				val, found = lookupEnv(key)
			}
			if !found {
				continue
			}
			setEnvVar(envMap, key, val)
			if !IsEnvPlaceholder(val) && (len(val) >= 12 || looksLikeSecretValue(val)) {
				if _, dup := seenSecrets[val]; !dup {
					seenSecrets[val] = struct{}{}
					secretValues = append(secretValues, val)
				}
			}
		}
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	env = make([]string, 0, len(keys))
	for _, k := range keys {
		env = append(env, k+"="+envMap[k])
	}
	return env, secretValues, nil
}

func lookupInEnvMap(m map[string]string, key string) (string, bool) {
	if val, ok := m[key]; ok {
		return val, true
	}
	if runtime.GOOS == "windows" {
		for k, v := range m {
			if strings.EqualFold(k, key) {
				return v, true
			}
		}
	}
	return "", false
}

// ResolveIsolatedHome 返回与受保护 StateDir 物理分离的隔离 HOME 目录路径。
// 默认落位于 os.TempDir()/wardcage-homes/<uid>-<safeServerID>（Windows 无 uid 前缀）。
func ResolveIsolatedHome(opts EnvOptions) string {
	if trimmed := strings.TrimSpace(opts.IsolatedHome); trimmed != "" {
		return filepath.Clean(trimmed)
	}
	safeServerID := sanitizePathToken(opts.ServerID)
	if safeServerID == "" {
		safeServerID = "default"
	}
	baseDir := filepath.Join(os.TempDir(), "wardcage-homes")
	if runtime.GOOS == "windows" {
		return filepath.Join(baseDir, safeServerID)
	}
	return filepath.Join(baseDir, fmt.Sprintf("%d-%s", os.Getuid(), safeServerID))
}

func resolveIsolatedHome(opts EnvOptions) string {
	return ResolveIsolatedHome(opts)
}

func ensureIsolatedHomeDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func sanitizePathToken(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	res := strings.Trim(b.String(), ".")
	if res == "" {
		return "default"
	}
	return res
}

func setEnvVar(envMap map[string]string, key, val string) {
	if runtime.GOOS == "windows" {
		for existing := range envMap {
			if strings.EqualFold(existing, key) && existing != key {
				delete(envMap, existing)
			}
		}
	}
	envMap[key] = val
}

var blockedPassthroughSubstrings = []string{
	"SECRET",
	"TOKEN",
	"PASSWORD",
	"PASSWD",
	"API_KEY",
	"APIKEY",
	"PRIVATE_KEY",
	"AUTH_KEY",
	"ACCESS_KEY",
}

func isBlockedPassthroughEnvName(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	for _, sub := range blockedPassthroughSubstrings {
		if strings.Contains(upper, sub) {
			return true
		}
	}
	return false
}

func isDeclaredInjectedSecret(srv config.ServerConfig, key string) bool {
	if len(srv.InjectedSecrets) == 0 {
		return false
	}
	if runtime.GOOS == "windows" {
		for k := range srv.InjectedSecrets {
			if strings.EqualFold(k, key) {
				return true
			}
		}
		return false
	}
	_, ok := srv.InjectedSecrets[key]
	return ok
}
