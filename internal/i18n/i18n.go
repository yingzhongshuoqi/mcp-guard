package i18n

import (
	"fmt"
	"os"
	"strings"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

// Lang represents a supported CLI display language.
type Lang string

const (
	// ZH selects Simplified Chinese CLI output.
	ZH Lang = "zh"
	// EN selects English CLI output.
	EN Lang = "en"

	// EnvLang overrides automatic OS locale detection when --lang is not passed.
	EnvLang = "WARDCAGE_LANG"
	// LegacyEnvLang is the deprecated fallback environment variable for EnvLang.
	LegacyEnvLang = "MCP_GUARD_LANG"
)

// ParseLang parses an explicit language value (e.g. "zh", "en", "zh-CN", "en-US").
func ParseLang(raw string) (Lang, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	norm = strings.ReplaceAll(norm, "_", "-")
	switch {
	case norm == "zh" || strings.HasPrefix(norm, "zh-"):
		return ZH, nil
	case norm == "en" || strings.HasPrefix(norm, "en-"):
		return EN, nil
	default:
		return "", fmt.Errorf("invalid language %q (supported: zh, en)", raw)
	}
}

// DetectFromLocale maps a POSIX/BCP-47 locale string (such as "zh_CN.UTF-8" or "en_US.UTF-8")
// to a supported Lang. Returns (EN, false) when empty or neutral ("C", "POSIX").
func DetectFromLocale(locale string) (Lang, bool) {
	norm := strings.TrimSpace(locale)
	if norm == "" {
		return EN, false
	}
	if idx := strings.IndexAny(norm, ".@"); idx >= 0 {
		norm = norm[:idx]
	}
	norm = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(norm), "_", "-"))
	switch {
	case norm == "" || norm == "c" || norm == "posix":
		return EN, false
	case norm == "zh" || strings.HasPrefix(norm, "zh-"):
		return ZH, true
	case norm == "en" || strings.HasPrefix(norm, "en-"):
		return EN, true
	default:
		return EN, true
	}
}

// Resolve determines the active CLI language in strict priority order:
//  1. Explicit flagVal (--lang zh|en)
//  2. Environment variable WARDCAGE_LANG (falling back to MCP_GUARD_LANG)
//  3. OS locale (LC_ALL / LC_MESSAGES / LANG on Unix; LANG or Win32 GetUserDefaultUILanguage on Windows)
func Resolve(flagVal string) (Lang, error) {
	return ResolveWith(flagVal, os.LookupEnv, detectOSLocale)
}

// ResolveWith resolves language with injectable environment and OS-locale providers for deterministic testing.
func ResolveWith(flagVal string, lookupEnv func(string) (string, bool), osDetect func() Lang) (Lang, error) {
	if strings.TrimSpace(flagVal) != "" {
		return ParseLang(flagVal)
	}
	if lookupEnv != nil {
		if envVal, ok, _ := protocol.LookupEnvWithCompat(lookupEnv, EnvLang, LegacyEnvLang); ok {
			if lang, err := ParseLang(envVal); err == nil {
				return lang, nil
			}
		}
	}
	if osDetect != nil {
		if lang := osDetect(); lang == ZH || lang == EN {
			return lang, nil
		}
	}
	return EN, nil
}

// Pick returns zhText when lang is ZH, otherwise enText.
func Pick(lang Lang, zhText, enText string) string {
	if lang == ZH {
		return zhText
	}
	return enText
}

func detectLocaleFromEnv(lookupEnv func(string) (string, bool)) (Lang, bool) {
	if lookupEnv == nil {
		return EN, false
	}
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if val, ok := lookupEnv(key); ok {
			if lang, matched := DetectFromLocale(val); matched {
				return lang, true
			}
		}
	}
	return EN, false
}
