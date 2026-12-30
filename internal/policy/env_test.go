package policy

import (
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
)

func TestBuildChildEnv_OSBaselineAndIsolateAppData(t *testing.T) {
	hostEnv := map[string]string{
		"PATH":                     "/usr/local/bin:/usr/bin",
		"LANG":                     "en_US.UTF-8",
		"AWS_SECRET_ACCESS_KEY":    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"OP_SERVICE_ACCOUNT_TOKEN": "ops_eyJ0b2tlbl9pZCI6IjEyMzQ1Njc4OTAifQ_secret99",
		"GITHUB_TOKEN":             "ghp_9aBcDeFgHiJkLmNoPqRsTuVwXyZ",
		"OPENAI_API_KEY":           "sk-proj-secret1234567890abcdef",
		"ANTHROPIC_API_KEY":        "sk-ant-api03-secret1234567890",
		// Windows baseline vars
		"SYSTEMROOT":          `C:\Windows`,
		"COMSPEC":             `C:\Windows\System32\cmd.exe`,
		"WINDIR":              `C:\Windows`,
		"PATHEXT":             ".COM;.EXE;.BAT;.CMD",
		"TEMP":                `C:\Temp`,
		"TMP":                 `C:\Temp`,
		"APPDATA":             `C:\Users\alice\AppData\Roaming`,
		"LOCALAPPDATA":        `C:\Users\alice\AppData\Local`,
		"ProgramData":         `C:\ProgramData`,
		"HOMEDRIVE":           "C:",
		"HOMEPATH":            `\Users\alice`,
		"NODE_EXTRA_CA_CERTS": `C:\certs\corp.pem`,
		// Unix baseline vars
		"XDG_CACHE_HOME":   "/home/alice/.cache",
		"NPM_CONFIG_CACHE": "/home/alice/.npm",
		"UV_CACHE_DIR":     "/home/alice/.cache/uv",
		"HTTP_PROXY":       "http://127.0.0.1:7890",
		"HTTPS_PROXY":      "http://127.0.0.1:7890",
		"NO_PROXY":         "localhost,127.0.0.1",
		"SSL_CERT_FILE":    "/etc/ssl/certs/ca-certificates.crt",
	}
	lookup := func(k string) (string, bool) {
		v, ok := hostEnv[k]
		return v, ok
	}

	isolatedHome := t.TempDir()
	env, _, err := BuildChildEnv(EnvOptions{
		ServerID:     "fs",
		Config:       config.DefaultConfig(),
		IsolatedHome: isolatedHome,
		LookupEnv:    lookup,
	})
	if err != nil {
		t.Fatalf("BuildChildEnv: %v", err)
	}
	m := envSliceToMap(env)

	for _, forbidden := range []string{"AWS_SECRET_ACCESS_KEY", "OP_SERVICE_ACCOUNT_TOKEN", "GITHUB_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"} {
		if _, exists := m[forbidden]; exists {
			t.Fatalf("sensitive host var %q leaked into child env", forbidden)
		}
	}

	if runtime.GOOS == "windows" {
		for _, want := range []string{"APPDATA", "LOCALAPPDATA", "ProgramData", "HOMEDRIVE", "HOMEPATH", "NODE_EXTRA_CA_CERTS"} {
			if m[want] != hostEnv[want] {
				t.Fatalf("Windows var %q = %q, want %q", want, m[want], hostEnv[want])
			}
		}

		// IsolateAppData=true strips AppData/CA/HomeDrive vars while retaining essentials.
		envIso, _, err := BuildChildEnv(EnvOptions{
			ServerID:       "fs",
			Config:         config.DefaultConfig(),
			IsolatedHome:   isolatedHome,
			IsolateAppData: true,
			LookupEnv:      lookup,
		})
		if err != nil {
			t.Fatalf("BuildChildEnv(IsolateAppData): %v", err)
		}
		mIso := envSliceToMap(envIso)
		for _, stripped := range []string{"APPDATA", "LOCALAPPDATA", "ProgramData", "HOMEDRIVE", "HOMEPATH", "NODE_EXTRA_CA_CERTS"} {
			if _, exists := mIso[stripped]; exists {
				t.Fatalf("IsolateAppData=true should omit %q", stripped)
			}
		}
	} else {
		for _, want := range []string{"XDG_CACHE_HOME", "NPM_CONFIG_CACHE", "UV_CACHE_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE"} {
			if m[want] != hostEnv[want] {
				t.Fatalf("Unix var %q = %q, want %q", want, m[want], hostEnv[want])
			}
		}
	}
}

func TestBuildChildEnv_UnixSkipsSecretLookingBaselineVars(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix baseline filtering test")
	}
	lookup := func(k string) (string, bool) {
		switch k {
		case "PATH":
			return "/usr/bin", true
		case "HTTP_PROXY":
			return "http://user:supersecretpass@proxy.internal:8080", true
		case "NPM_CONFIG_CACHE":
			return "sk-proj-a1b2c3d4e5f6g7h8i9j0", true
		case "XDG_CACHE_HOME":
			return "/tmp/xdg-cache", true
		default:
			return "", false
		}
	}

	env, _, err := BuildChildEnv(EnvOptions{
		ServerID:     "srv",
		Config:       config.DefaultConfig(),
		IsolatedHome: t.TempDir(),
		LookupEnv:    lookup,
	})
	if err != nil {
		t.Fatalf("BuildChildEnv: %v", err)
	}
	m := envSliceToMap(env)
	if _, ok := m["HTTP_PROXY"]; ok {
		t.Fatalf("HTTP_PROXY with embedded password must not pass")
	}
	if _, ok := m["NPM_CONFIG_CACHE"]; ok {
		t.Fatalf("NPM_CONFIG_CACHE with secret token must not pass")
	}
	if m["XDG_CACHE_HOME"] != "/tmp/xdg-cache" {
		t.Fatalf("expected XDG_CACHE_HOME=/tmp/xdg-cache, got %q", m["XDG_CACHE_HOME"])
	}
}

func TestBuildChildEnv_ClientEnvAllowlistPlaceholdersAndSecretRegistration(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Servers["gh"] = config.ServerConfig{
		Transport: "stdio",
		ClientEnvAllowlist: []string{
			"GITHUB_PERSONAL_ACCESS_TOKEN",
			"LITERAL_FROM_LOOKUP",
			"INPUT_REF",
			"DOLLAR_REF",
			"SHORT_MODE",
		},
	}

	lookup := func(k string) (string, bool) {
		switch k {
		case "PATH":
			return "/usr/bin", true
		case "LITERAL_FROM_LOOKUP":
			return "ghp_9aBcDeFgHiJkLmNoPqRsTuVw", true
		case "UNALLOWED_SECRET":
			return "sk-proj-shouldneverleak1234", true
		default:
			return "", false
		}
	}

	env, secretValues, err := BuildChildEnv(EnvOptions{
		ServerID:     "gh",
		Config:       cfg,
		IsolatedHome: t.TempDir(),
		LookupEnv:    lookup,
		ExplicitEnv: []string{
			"GITHUB_PERSONAL_ACCESS_TOKEN=${env:GITHUB_TOKEN}",
			"INPUT_REF=${input:api_key}",
			"DOLLAR_REF=$MY_VAR",
			"SHORT_MODE=oauth",
		},
	})
	if err != nil {
		t.Fatalf("BuildChildEnv: %v", err)
	}

	m := envSliceToMap(env)
	if m["GITHUB_PERSONAL_ACCESS_TOKEN"] != "${env:GITHUB_TOKEN}" {
		t.Fatalf("placeholder ${env:GITHUB_TOKEN} corrupted: %q", m["GITHUB_PERSONAL_ACCESS_TOKEN"])
	}
	if m["INPUT_REF"] != "${input:api_key}" {
		t.Fatalf("placeholder ${input:api_key} corrupted: %q", m["INPUT_REF"])
	}
	if m["DOLLAR_REF"] != "$MY_VAR" {
		t.Fatalf("placeholder $MY_VAR corrupted: %q", m["DOLLAR_REF"])
	}
	if m["LITERAL_FROM_LOOKUP"] != "ghp_9aBcDeFgHiJkLmNoPqRsTuVw" {
		t.Fatalf("LITERAL_FROM_LOOKUP missing: %q", m["LITERAL_FROM_LOOKUP"])
	}
	if _, leaked := m["UNALLOWED_SECRET"]; leaked {
		t.Fatal("unlisted secret leaked into child env")
	}

	// Literal non-placeholder >= 12B MUST be registered in secretValues for redaction,
	// while placeholders and short enum values MUST NOT.
	if !slices.Contains(secretValues, "ghp_9aBcDeFgHiJkLmNoPqRsTuVw") {
		t.Fatalf("expected literal client_env_allowlist value in secretValues, got %v", secretValues)
	}
	for _, nonSecret := range []string{"${env:GITHUB_TOKEN}", "${input:api_key}", "$MY_VAR", "oauth"} {
		if slices.Contains(secretValues, nonSecret) {
			t.Fatalf("non-secret/placeholder %q must NOT be registered in secretValues: %v", nonSecret, secretValues)
		}
	}

	// Verify outbound redactor masks the registered literal value.
	redactor := NewRedactor(secretValues, nil)
	out, changed := redactor.RedactString("gh", "s1", "tools/call", "$.text", "leaked=ghp_9aBcDeFgHiJkLmNoPqRsTuVw")
	if !changed || strings.Contains(out, "ghp_9aBcDeFgHiJkLmNoPqRsTuVw") || !strings.Contains(out, RedactedPlaceholder) {
		t.Fatalf("expected registered client_env_allowlist secret to be redacted, got %q", out)
	}
}
