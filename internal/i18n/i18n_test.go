package i18n

import "testing"

func TestParseLang(t *testing.T) {
	valid := map[string]Lang{
		"zh":      ZH,
		"ZH":      ZH,
		"zh-CN":   ZH,
		"zh_CN":   ZH,
		"zh-Hant": ZH,
		"en":      EN,
		"EN":      EN,
		"en-US":   EN,
		"en_GB":   EN,
	}
	for in, want := range valid {
		got, err := ParseLang(in)
		if err != nil {
			t.Fatalf("ParseLang(%q): unexpected error: %v", in, err)
		}
		if got != want {
			t.Fatalf("ParseLang(%q) = %q, want %q", in, got, want)
		}
	}

	for _, bad := range []string{"", "   ", "fr", "ja", "de-DE"} {
		if _, err := ParseLang(bad); err == nil {
			t.Fatalf("ParseLang(%q): expected error", bad)
		}
	}
}

func TestDetectFromLocale(t *testing.T) {
	tests := []struct {
		locale  string
		want    Lang
		matched bool
	}{
		{locale: "zh_CN.UTF-8", want: ZH, matched: true},
		{locale: "zh-Hans-CN", want: ZH, matched: true},
		{locale: "en_US.UTF-8", want: EN, matched: true},
		{locale: "fr_FR.UTF-8", want: EN, matched: true},
		{locale: "C", want: EN, matched: false},
		{locale: "POSIX", want: EN, matched: false},
		{locale: "C.UTF-8", want: EN, matched: false},
		{locale: "", want: EN, matched: false},
	}

	for _, tc := range tests {
		got, matched := DetectFromLocale(tc.locale)
		if got != tc.want || matched != tc.matched {
			t.Fatalf("DetectFromLocale(%q) = (%q, %v), want (%q, %v)", tc.locale, got, matched, tc.want, tc.matched)
		}
	}
}

func TestResolvePriorityOrder(t *testing.T) {
	envMap := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}

	// 1. Flag overrides env and OS.
	got, err := ResolveWith("en", envMap(map[string]string{EnvLang: "zh"}), func() Lang { return ZH })
	if err != nil || got != EN {
		t.Fatalf("flag priority: got (%q, %v), want (en, nil)", got, err)
	}

	// 2. Invalid flag returns error.
	if _, err := ResolveWith("es", envMap(nil), func() Lang { return EN }); err == nil {
		t.Fatalf("expected error on invalid flag")
	}

	// 3. Env WARDCAGE_LANG overrides legacy MCP_GUARD_LANG and OS locale.
	got, err = ResolveWith("", envMap(map[string]string{EnvLang: "zh", LegacyEnvLang: "en"}), func() Lang { return EN })
	if err != nil || got != ZH {
		t.Fatalf("env priority: got (%q, %v), want (zh, nil)", got, err)
	}

	// 3b. Legacy MCP_GUARD_LANG fallback works when WARDCAGE_LANG is unset.
	got, err = ResolveWith("", envMap(map[string]string{LegacyEnvLang: "zh"}), func() Lang { return EN })
	if err != nil || got != ZH {
		t.Fatalf("legacy env fallback: got (%q, %v), want (zh, nil)", got, err)
	}

	// 4. Invalid env falls back cleanly to OS locale.
	got, err = ResolveWith("", envMap(map[string]string{EnvLang: "unknown"}), func() Lang { return ZH })
	if err != nil || got != ZH {
		t.Fatalf("invalid env fallback: got (%q, %v), want (zh, nil)", got, err)
	}

	// 5. OS locale fallback when flag & env unset.
	got, err = ResolveWith("", envMap(nil), func() Lang { return ZH })
	if err != nil || got != ZH {
		t.Fatalf("OS fallback: got (%q, %v), want (zh, nil)", got, err)
	}

	// 6. Pick helper.
	if Pick(ZH, "中文", "English") != "中文" {
		t.Fatalf("Pick(ZH) mismatch")
	}
	if Pick(EN, "中文", "English") != "English" {
		t.Fatalf("Pick(EN) mismatch")
	}
}

func TestDetectLocaleFromEnvOrder(t *testing.T) {
	lookup := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}

	// LC_ALL takes precedence over LANG.
	if lang, ok := detectLocaleFromEnv(lookup(map[string]string{"LC_ALL": "zh_CN.UTF-8", "LANG": "en_US.UTF-8"})); !ok || lang != ZH {
		t.Fatalf("LC_ALL priority failed: (%q, %v)", lang, ok)
	}

	// Neutral LC_ALL=C falls through to LC_MESSAGES/LANG.
	if lang, ok := detectLocaleFromEnv(lookup(map[string]string{"LC_ALL": "C", "LANG": "zh_TW.UTF-8"})); !ok || lang != ZH {
		t.Fatalf("neutral LC_ALL fallthrough failed: (%q, %v)", lang, ok)
	}
}
