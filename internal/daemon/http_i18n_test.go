package daemon

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode"
)

func fetchEmbeddedIndexHTML(t *testing.T) string {
	t.Helper()
	d := startTestDaemon(t, Options{StateDir: t.TempDir()})
	resp, err := http.Get(d.BaseURL() + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read GET / body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/html; charset=utf-8", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	return string(bodyBytes)
}

func TestDaemonStaticHTMLBilingualToggleAndPersistence(t *testing.T) {
	html := fetchEmbeddedIndexHTML(t)

	requiredControlsAndHooks := []string{
		`WardCage Control Plane`,
		`WardCage 控制面板`,
		`id="btn-lang-toggle"`,
		`中文 / EN`,
		`wardcage_lang`,
		`mcp_guard_lang`,
		`localStorage.getItem`,
		`localStorage.setItem`,
		`navigator.language`,
		`/^zh/i`,
		`document.documentElement.lang`,
		// Existing DOM IDs must remain intact for compatibility.
		`id="stream-status"`,
		`id="token-status"`,
		`id="btn-health"`,
		`id="btn-kill"`,
		`id="output"`,
		`id="pending-count"`,
		`id="hitl-empty"`,
		`id="hitl-list"`,
		`id="taint-session-id"`,
		`id="btn-inspect-taint"`,
		`id="taint-info"`,
		`id="taint-clear-reason"`,
		`id="taint-clear-confirm"`,
		`id="btn-clear-taint"`,
		`id="taint-output"`,
		// Wave 2 Web Console controls & hooks.
		`id="btn-notify-toggle"`,
		`wardcage_notify`,
		`mcp_guard_notify`,
		`Notification.requestPermission`,
		`countdown-badge`,
		`expires_at_ms`,
		`keydown`,
		`scheduleSSEReconnect`,
		`15000`,
		`buildYamlRuleSnippet`,
		`导出 YAML 规则`,
		`id="pins-panel"`,
		`id="btn-refresh-pins"`,
		`id="pins-empty"`,
		`id="pins-list"`,
		`id="pins-output"`,
		`/api/v1/pins`,
		// Phase 2B Web OOBE & Observations controls & hooks.
		`Local MCP Security Audit & One-Click Protection Overview`,
		`本机 MCP 安全体检与一键防护总览`,
		`id="oobe-panel"`,
		`id="hitl-panel"`,
		`id="btn-oobe-refresh"`,
		`id="btn-oobe-preview"`,
		`id="btn-oobe-apply"`,
		`id="btn-oobe-rollback"`,
		`id="observations-panel"`,
		`id="btn-refresh-observations"`,
		`id="btn-converge-preview"`,
		`id="btn-converge-apply"`,
		`/api/v1/oobe/overview`,
		`/api/v1/oobe/preview`,
		`/api/v1/oobe/apply`,
		`/api/v1/oobe/rollback`,
		`/api/v1/observations`,
		`/api/v1/policy/converge`,
	}
	for _, want := range requiredControlsAndHooks {
		if !strings.Contains(html, want) {
			t.Errorf("embedded index.html missing bilingual/DOM requirement %q", want)
		}
	}
}

func TestDaemonStaticHTMLI18nDictionaryParity(t *testing.T) {
	html := fetchEmbeddedIndexHTML(t)

	const startMarker = "/*I18N_START*/"
	const endMarker = "/*I18N_END*/"
	startIdx := strings.Index(html, startMarker)
	endIdx := strings.Index(html, endMarker)
	if startIdx < 0 || endIdx <= startIdx {
		t.Fatalf("embedded index.html missing I18N dictionary markers (%s ... %s)", startMarker, endMarker)
	}
	rawJSON := strings.TrimSpace(html[startIdx+len(startMarker) : endIdx])

	var dict map[string]map[string]string
	if err := json.Unmarshal([]byte(rawJSON), &dict); err != nil {
		t.Fatalf("unmarshal embedded I18N dictionary: %v", err)
	}

	en, hasEN := dict["en"]
	zh, hasZH := dict["zh"]
	if !hasEN || !hasZH {
		t.Fatalf("expected both 'en' and 'zh' locales in I18N dictionary, got keys=%v", len(dict))
	}
	if len(en) < 30 {
		t.Fatalf("expected comprehensive i18n dictionary (>= 30 keys), got %d", len(en))
	}

	for key, enVal := range en {
		if strings.TrimSpace(enVal) == "" {
			t.Errorf("en[%q] is empty", key)
		}
		zhVal, ok := zh[key]
		if !ok {
			t.Errorf("zh dictionary missing key %q", key)
			continue
		}
		if strings.TrimSpace(zhVal) == "" {
			t.Errorf("zh[%q] is empty", key)
		}
		if !containsHanRune(zhVal) {
			t.Errorf("zh[%q] = %q does not contain Chinese characters", key, zhVal)
		}
		for _, v := range []string{enVal, zhVal} {
			if strings.ContainsAny(v, "<>") {
				t.Errorf("i18n key %q contains angle brackets: %q", key, v)
			}
		}
	}
	for key := range zh {
		if _, ok := en[key]; !ok {
			t.Errorf("zh dictionary contains extra key %q missing from en", key)
		}
	}

	// Spot-check critical bilingual static UI keys.
	requiredKeys := []string{
		"pageTitle",
		"headerTitle",
		"notifyOff",
		"notifyOn",
		"streamConnected",
		"streamReconnectingPrefix",
		"btnHealth",
		"btnKill",
		"headingPendingHitl",
		"hitlShortcutsHint",
		"hitlEmpty",
		"countdownPrefix",
		"taintedPrefix",
		"btnApproveOnce",
		"btnApproveLease",
		"btnDeny",
		"btnExportYaml",
		"headingPins",
		"btnRefreshPins",
		"pinsEmpty",
		"metaPinHash",
		"metaPrevPinHash",
		"metaDiffSummary",
		"btnTrustPin",
		"btnForceTrustPin",
		"headingSessionTaint",
		"btnInspectTaint",
		"btnClearTaint",
		"taintSessionRequired",
		"headingOobe",
		"btnOobeRefresh",
		"btnOobePreview",
		"btnOobeApply",
		"btnOobeRollback",
		"oobeLethalTrifectaAlert",
		"oobePlaintextSecretAlert",
		"headingObservations",
		"btnRefreshObservations",
		"btnConvergePreview",
		"btnConvergeApply",
	}
	for _, k := range requiredKeys {
		if _, ok := en[k]; !ok {
			t.Errorf("missing critical i18n key %q", k)
		}
	}
}

func TestDaemonStaticHTMLI18nSecurityAndAntiASI09Invariants(t *testing.T) {
	html := fetchEmbeddedIndexHTML(t)

	// Security & anti-ASI09 invariants: token scrub, Bearer fetch stream, strict textContent,
	// and verbatim rendering of server-provided evidence fields.
	required := []string{
		`#token=`,
		`window.location.hash`,
		`window.history.replaceState(null, "", "/")`,
		`fetch(`,
		`resp.body.getReader()`,
		`"Authorization"`,
		`"Bearer "`,
		`textContent`,
		`card.server_id`,
		`card.tool_name`,
		`norm.resolved_paths`,
		`norm.content_sha256`,
		`card.active_taints`,
		`card.taint_reason`,
		`card.allow_multi_call_lease`,
		`ts.active_taints`,
		`pin.diff_summary`,
		`pin.prev_pin_hash`,
		`/api/v1/hitl/stream`,
		`/api/v1/pins`,
		`/api/v1/kill`,
		`/clear-taint`,
	}
	for _, want := range required {
		if !strings.Contains(html, want) {
			t.Errorf("embedded index.html missing security/anti-ASI09 invariant %q", want)
		}
	}

	// Zero external assets and zero unsafe DOM HTML injection APIs.
	forbidden := []string{
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"document.write",
		"EventSource",
		"eval(",
		"new Function",
		"http://",
		"https://",
		"<link ",
		"<script src=",
	}
	for _, bad := range forbidden {
		if strings.Contains(html, bad) {
			t.Errorf("embedded index.html contains forbidden pattern %q", bad)
		}
	}
}

func containsHanRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}
