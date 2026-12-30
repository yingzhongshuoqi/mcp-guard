package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
)

// DefaultTestHelperEnvAllowlist lists explicit Go test-helper environment variables
// preserved when launching child STDIO test subprocesses so existing mock harnesses
// function under clean-room environment isolation.
var DefaultTestHelperEnvAllowlist = []string{
	"GO_WANT_HELPER_PROCESS",
	"MCP_HELPER_MODE",
	"MCP_GUARD_CLI_TEST_HELPER",
	"MCP_GUARD_TESTUTIL_STDIO_HELPER",
	"MCP_GUARD_TESTUTIL_STDIO_OPTS",
	"MCP_GUARD_M0_ACC_HELPER",
	"MCP_GUARD_M0_ACC_STATE_DIR",
	"MCP_GUARD_M0_ACC_BIN_PATH",
	"MCP_GUARD_M0_ACC_RESULT_PREFIX",
}

// EnvOptions configures isolated child environment construction for a single MCP server.
type EnvOptions struct {
	ServerID             string
	Config               *config.Config
	StateDir             string
	IsolatedHome         string
	ExplicitEnv          []string
	PassthroughAllowlist []string
	LookupEnv            func(string) (string, bool)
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
// injected_secrets strictly for opts.ServerID, isolates HOME/USERPROFILE, and
// preserves explicit Go test helper allowlist variables.
func BuildChildEnv(opts EnvOptions) (env []string, secretValues []string, err error) {
	lookupEnv := opts.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}

	envMap := make(map[string]string)

	// 1. Minimal baseline: PATH, isolated HOME/USERPROFILE, LANG, and Windows runtime essentials.
	if pathVal, ok := lookupEnv("PATH"); ok && pathVal != "" {
		setEnvVar(envMap, "PATH", pathVal)
	}

	isolatedHome := resolveIsolatedHome(opts)
	setEnvVar(envMap, "HOME", isolatedHome)
	if runtime.GOOS == "windows" {
		setEnvVar(envMap, "USERPROFILE", isolatedHome)
		for _, winKey := range []string{"SYSTEMROOT", "COMSPEC", "WINDIR", "PATHEXT", "TEMP", "TMP"} {
			if val, ok := lookupEnv(winKey); ok && val != "" {
				setEnvVar(envMap, winKey, val)
			}
		}
	} else {
		setEnvVar(envMap, "USERPROFILE", isolatedHome)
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
	for _, kv := range opts.ExplicitEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, nil, fmt.Errorf("invalid explicit env entry %q: expected KEY=VALUE", kv)
		}
		setEnvVar(envMap, k, v)
	}

	// 4. Per-server injected_secrets (resolved exclusively for opts.ServerID).
	resolvedSecrets, secretValues, err := ResolveServerSecrets(opts.Config, opts.ServerID, lookupEnv)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range resolvedSecrets {
		setEnvVar(envMap, k, v)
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

func resolveIsolatedHome(opts EnvOptions) string {
	if trimmed := strings.TrimSpace(opts.IsolatedHome); trimmed != "" {
		return filepath.Clean(trimmed)
	}
	safeServerID := sanitizePathToken(opts.ServerID)
	if safeServerID == "" {
		safeServerID = "default"
	}
	if trimmedState := strings.TrimSpace(opts.StateDir); trimmedState != "" {
		return filepath.Join(filepath.Clean(trimmedState), "sandbox", safeServerID)
	}
	return filepath.Join(os.TempDir(), "mcp-guard-sandbox", safeServerID)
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
