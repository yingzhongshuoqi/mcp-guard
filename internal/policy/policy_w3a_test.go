package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

func TestW3A_SEC04_CELNormalizationAndFunctions(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Servers["fs"] = config.ServerConfig{
		Transport: "stdio",
		AllowTools: []config.AllowToolConfig{
			{
				Name:         "read_file",
				RiskLevel:    "low",
				CelCondition: `!args.path.contains('..') && !args.nested.items.exists(x, x.contains('..'))`,
			},
			{
				Name:         "fetch_decoded",
				RiskLevel:    "medium",
				CelCondition: `!url_decode(args.target).contains('..') && norm_nfkc(args.label) == 'safe+100%'`,
			},
			{
				Name:         "check_plus",
				RiskLevel:    "low",
				CelCondition: `url_decode(args.q) == 'a+b c'`,
			},
		},
	}

	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	t.Run("nfkc_and_cf_stripped_in_cel_args_without_mutating_wire", func(t *testing.T) {
		// Fullwidth key "ｐａｔｈ" and fullwidth dots "．．" + ZWSP "\u200b" + Bidi "\u202e" + Tag "\U000E0001".
		rawWire := json.RawMessage(`{"ｐａｔｈ":"/workspace/．．/etc/passwd","nested":{"items":["ok\u200b..\u202e\U000E0001/secret"]}}`)
		snapshot := append([]byte(nil), rawWire...)

		_, err := eng.EvaluateToolCall(context.Background(), "fs", "read_file", rawWire)
		pe, ok := protocol.AsProtocolError(err)
		if !ok || pe.Code != protocol.ErrPolicyDenied {
			t.Fatalf("expected ErrPolicyDenied (-32012) for NFKC/Cf traversal bypass, got %v", err)
		}
		if !bytes.Equal(rawWire, snapshot) {
			t.Fatalf("wire arguments mutated! got %s, want %s", string(rawWire), string(snapshot))
		}
	})

	t.Run("nested_invisible_cf_in_leaf_blocked", func(t *testing.T) {
		raw := json.RawMessage(`{"path":"/workspace/safe","nested":{"items":["a","b/.\u200b./c"]}}`)
		_, err := eng.EvaluateToolCall(context.Background(), "fs", "read_file", raw)
		if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
			t.Fatalf("expected -32012 for ZWSP split '..', got %v", err)
		}
	})

	t.Run("literal_percent_filenames_preserved_when_not_url_decoded", func(t *testing.T) {
		for _, benignPath := range []string{
			"sub/q1_%2e%2e_summary.md",
			"100%20_report.txt",
		} {
			raw, _ := json.Marshal(map[string]any{
				"path":   benignPath,
				"nested": map[string]any{"items": []string{"clean"}},
			})
			res, err := eng.EvaluateToolCall(context.Background(), "fs", "read_file", raw)
			if err != nil || !res.Allowed {
				t.Fatalf("expected benign percent filename %q to pass !args.path.contains('..'), got res=%+v err=%v", benignPath, res, err)
			}
		}
	})

	t.Run("explicit_url_decode_and_norm_nfkc_functions", func(t *testing.T) {
		// Benign literal '+' preserved by SafeURLDecode.
		okArgs := json.RawMessage(`{"target":"docs/100%20_report.txt","label":"ｓａｆｅ\u200b+100%"}`)
		if res, err := eng.EvaluateToolCall(context.Background(), "fs", "fetch_decoded", okArgs); err != nil || !res.Allowed {
			t.Fatalf("expected fetch_decoded benign call to pass, got res=%+v err=%v", res, err)
		}

		// Single-encoded traversal caught by explicit url_decode(args.target).
		enc1 := json.RawMessage(`{"target":"sub/%2e%2e/etc/passwd","label":"safe+100%"}`)
		if _, err := eng.EvaluateToolCall(context.Background(), "fs", "fetch_decoded", enc1); err == nil {
			t.Fatal("expected single URL-encoded traversal to be blocked by url_decode(args.target)")
		}

		// Double-encoded traversal caught by SafeURLDecode(..., 3).
		enc2 := json.RawMessage(`{"target":"sub/%252e%252e/etc/passwd","label":"safe+100%"}`)
		if _, err := eng.EvaluateToolCall(context.Background(), "fs", "fetch_decoded", enc2); err == nil {
			t.Fatal("expected double URL-encoded traversal to be blocked by url_decode(args.target)")
		}

		// Plus sign preserved literally in url_decode while %20 becomes space.
		if res, err := eng.EvaluateToolCall(context.Background(), "fs", "check_plus", json.RawMessage(`{"q":"a+b%20c"}`)); err != nil || !res.Allowed {
			t.Fatalf("expected url_decode('a+b%%20c') == 'a+b c', got res=%+v err=%v", res, err)
		}
	})

	t.Run("duplicate_normalized_key_collision_fails_closed", func(t *testing.T) {
		raw := json.RawMessage(`{"path":"/workspace/ok","\u200bpath":"/workspace/../etc/passwd","nested":{"items":[]}}`)
		_, err := eng.EvaluateToolCall(context.Background(), "fs", "read_file", raw)
		if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
			t.Fatalf("expected -32012 on duplicate normalized key smuggling, got %v", err)
		}
	})

	t.Run("cel_timeout_preserved_with_custom_functions", func(t *testing.T) {
		var nums []string
		for i := 0; i < 40; i++ {
			nums = append(nums, `"`+string(rune('a'+i%26))+`"`)
		}
		var inner []string
		for i := 0; i < 500; i++ {
			inner = append(inner, `"%20"`)
		}
		listA := "[" + strings.Join(nums, ",") + "]"
		chunkB := "[" + strings.Join(inner, ",") + "]"
		listB := "(" + strings.Repeat(chunkB+"+", 9) + chunkB + ")"
		heavyCfg := config.DefaultConfig()
		heavyCfg.Servers["s"] = config.ServerConfig{
			AllowTools: []config.AllowToolConfig{{
				Name:         "heavy",
				CelCondition: listA + `.all(a, ` + listB + `.all(b, norm_nfkc(a) != url_decode(b)))`,
			}},
		}
		hEng, err := NewEngine(heavyCfg)
		if err != nil {
			t.Fatalf("NewEngine(heavyCfg): %v", err)
		}
		start := time.Now()
		_, err = hEng.EvaluateToolCall(context.Background(), "s", "heavy", json.RawMessage(`{}`))
		elapsed := time.Since(start)
		if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
			t.Fatalf("expected -32012 on heavy CEL timeout, got %v", err)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("CEL timeout took too long: %v", elapsed)
		}
	})
}

func TestW3A_SEC07_ExtendedSecretPatterns(t *testing.T) {
	var events []SecretLeakEvent
	r := NewRedactor(nil, func(ev SecretLeakEvent) {
		events = append(events, ev)
	})

	t.Run("slack_tokens", func(t *testing.T) {
		events = nil
		realTokens := []string{
			"xoxb-" + "123456789012-1234567890123-aBcDeFgHiJkLmNoPqRsTuVwX",
			"xoxp-" + "987654321098-123456789012-234567890123-abcdef1234567890abcdef",
			"xoxa-" + "2-849302918472-abcdef9876543210",
		}
		for _, tok := range realTokens {
			out, changed := r.RedactString("slack", "s1", "tools/call", "$.text", "token="+tok)
			if !changed || strings.Contains(out, tok) || !strings.Contains(out, RedactedPlaceholder) {
				t.Fatalf("expected Slack token %q to be redacted, got %q (changed=%v)", tok, out, changed)
			}
		}
		if len(events) != len(realTokens) {
			t.Fatalf("expected %d Slack leak events, got %+v", len(realTokens), events)
		}

		// Benign placeholders / low entropy.
		for _, benign := range []string{
			"xoxb-000000000000-000000000000",
			"xoxb-your-token-here-12345",
			"xoxb-example-slack-token",
			"xoxb-xxxxxxxxxxxxxx",
		} {
			if out, changed := r.RedactString("slack", "s1", "tools/call", "$.text", benign); changed || out != benign {
				t.Fatalf("expected benign Slack fixture %q untouched, got %q", benign, out)
			}
		}
	})

	t.Run("gcp_api_keys", func(t *testing.T) {
		events = nil
		const gcpKey = "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGt8"
		const gcpKey39 = "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGt8xy"

		// Standalone GCP API key.
		outStandalone, chStandalone := r.RedactString("maps", "s1", "tools/call", "$.text", "Use "+gcpKey+" for auth")
		if !chStandalone || strings.Contains(outStandalone, gcpKey) || outStandalone != "Use "+RedactedPlaceholder+" for auth" {
			t.Fatalf("expected standalone GCP key redacted, got %q (changed=%v)", outStandalone, chStandalone)
		}

		// URL query ?key=AIza...
		urlIn := "https://maps.googleapis.com/maps/api/geocode/json?address=1600+Amphitheatre&key=" + gcpKey39 + "&sensor=false"
		outURL, chURL := r.RedactString("maps", "s1", "tools/call", "$.url", urlIn)
		wantURL := "https://maps.googleapis.com/maps/api/geocode/json?address=1600+Amphitheatre&key=" + RedactedPlaceholder + "&sensor=false"
		if !chURL || outURL != wantURL {
			t.Fatalf("expected URL query GCP key redacted, got %q (want %q)", outURL, wantURL)
		}

		// JSON object value without key-name hint.
		jsonIn := json.RawMessage(`{"mapsCredential":"` + gcpKey39 + `","service":"geocode"}`)
		outJSON, chJSON, err := r.RedactJSON("maps", "s1", "tools/call", jsonIn)
		if err != nil || !chJSON {
			t.Fatalf("RedactJSON(GCP key) failed: changed=%v err=%v", chJSON, err)
		}
		var parsed map[string]string
		if err := json.Unmarshal(outJSON, &parsed); err != nil {
			t.Fatalf("unmarshal redacted GCP JSON failed: %v", err)
		}
		if parsed["mapsCredential"] != RedactedPlaceholder || parsed["service"] != "geocode" {
			t.Fatalf("unexpected redacted GCP JSON: %+v", parsed)
		}

		if len(events) != 3 {
			t.Fatalf("expected 3 GCP leak events, got %+v", events)
		}

		// Benign placeholders & low-entropy AIza values must NOT trigger redaction.
		for _, benign := range []string{
			"AIzaSyEXAMPLEPLACEHOLDER000000000000000",
			"AIzaSyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			"AIzaSyYour_Api_Key_Here_Placeholder_123",
			"AIzaSy00000000000000000000000000000000000",
		} {
			if got, ch := r.RedactString("maps", "s1", "tools/call", "$.text", benign); ch || got != benign {
				t.Fatalf("expected benign AIza fixture %q untouched, got %q", benign, got)
			}
		}
	})

	t.Run("pem_private_keys_and_gcp_sa_json", func(t *testing.T) {
		// Real multiline PEM block.
		pemReal := "prefix\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7p0q9wK2mP7qR4tW\n8yZ1bN5vC3jF6hL0sD9aQ2X8yZ1bN5vC\n-----END RSA PRIVATE KEY-----\nsuffix"
		out, changed := r.RedactString("k8s", "s1", "tools/call", "$.text", pemReal)
		if !changed || strings.Contains(out, "MIIEowIBAAKCAQEA") || !strings.Contains(out, "prefix\n"+RedactedPlaceholder+"\nsuffix") {
			t.Fatalf("expected PEM block redacted cleanly, got %q (changed=%v)", out, changed)
		}

		// GCP Service Account JSON with actual newline after JSON decode in RedactJSON.
		gcpJSON := json.RawMessage(`{"type":"service_account","project_id":"prod-1","private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\nAgEAAoIBAQD8yZ1bN5vC3jF6hL0sD9aQ2X\n-----END PRIVATE KEY-----\n","client_email":"sa@prod-1.iam.gserviceaccount.com"}`)
		redJSON, jChanged, err := r.RedactJSON("gcp", "s1", "tools/call", gcpJSON)
		if err != nil || !jChanged {
			t.Fatalf("RedactJSON(GCP SA) failed: changed=%v err=%v", jChanged, err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(redJSON, &parsed); err != nil {
			t.Fatalf("redacted GCP SA JSON invalid: %v (%s)", err, string(redJSON))
		}
		if parsed["client_email"] != "sa@prod-1.iam.gserviceaccount.com" || strings.Contains(string(redJSON), "MIIEvQIBADAN") {
			t.Fatalf("unexpected GCP SA JSON redaction result: %s", string(redJSON))
		}

		// Escaped \\n truncated PEM in raw text.
		escapedTrunc := `"private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj"`
		outEsc, chEsc := r.RedactString("gcp", "s1", "tools/call", "$.text", escapedTrunc)
		if !chEsc || strings.Contains(outEsc, "MIIEvQIBADAN") || !strings.Contains(outEsc, RedactedPlaceholder) {
			t.Fatalf("expected escaped truncated PEM redacted, got %q", outEsc)
		}

		// Benign prose mentions & placeholder/low-entropy PEMs must NOT fire.
		benignPEMs := []string{
			"Look for -----BEGIN PRIVATE KEY----- in your PEM file.",
			"PEM files start with -----BEGIN PRIVATE KEY----- and end with -----END PRIVATE KEY-----.",
			"-----BEGIN PRIVATE KEY-----\nEXAMPLEPLACEHOLDERDUMMYKEY12345678\n-----END PRIVATE KEY-----",
			"-----BEGIN PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END PRIVATE KEY-----",
		}
		for _, b := range benignPEMs {
			if got, ch := r.RedactString("doc", "s1", "tools/call", "$.text", b); ch || got != b {
				t.Fatalf("expected benign PEM text %q untouched, got %q", b, got)
			}
		}
	})

	t.Run("jwts", func(t *testing.T) {
		// Real 3-part JWT (payload contains example.com issuer; must STILL redact).
		jwtReal := "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiaXNzIjoiaHR0cHM6Ly9leGFtcGxlLmNvbSJ9.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		out, changed := r.RedactString("auth", "s1", "tools/call", "$.text", jwtReal)
		if !changed || strings.Contains(out, "eyJhbGciOi") || out != "Authorization: Bearer "+RedactedPlaceholder {
			t.Fatalf("expected JWT redacted, got %q (changed=%v)", out, changed)
		}

		// Invalid non-JSON header/payload or dummy signature must NOT fire.
		benignJWTs := []string{
			"eyJub3RfanNvbl9oZHI.eyJub3RfanNvbl9wYXlsb2Fk.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
			"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.xxxxxxxxxxxxxxxxxxxx",
			"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.example_placeholder_sig",
		}
		for _, b := range benignJWTs {
			if got, ch := r.RedactString("auth", "s1", "tools/call", "$.text", b); ch || got != b {
				t.Fatalf("expected benign/non-JWT %q untouched, got %q", b, got)
			}
		}
	})

	t.Run("db_uris_preserve_structure_and_filter_placeholders", func(t *testing.T) {
		realJSON := json.RawMessage(`{"dsn":"postgres://admin:S3cr3tPass!99@db.example.com:5432/prod","redis":"rediss://default:R3d1s#Pass99@cache.internal:6379/0"}`)
		out, changed, err := r.RedactJSON("db", "s1", "tools/call", realJSON)
		if err != nil || !changed {
			t.Fatalf("RedactJSON(DB URI) failed: changed=%v err=%v", changed, err)
		}
		var parsed map[string]string
		if err := json.Unmarshal(out, &parsed); err != nil {
			t.Fatalf("DB URI redaction broke JSON: %v (%s)", err, string(out))
		}
		if parsed["dsn"] != "postgres://admin:"+RedactedPlaceholder+"@db.example.com:5432/prod" {
			t.Fatalf("expected only password group redacted in dsn, got %q", parsed["dsn"])
		}
		if parsed["redis"] != "rediss://default:"+RedactedPlaceholder+"@cache.internal:6379/0" {
			t.Fatalf("expected only password group redacted in redis, got %q", parsed["redis"])
		}

		// Placeholders & template variables untouched.
		for _, benign := range []string{
			"postgres://user:password@localhost:5432/app",
			"mysql://user:changeme@db.internal:3306/app",
			"mongodb+srv://app:${DB_PASSWORD}@cluster0.mongodb.net/db",
			"postgres://app:<password>@db.example.com:5432/db",
			"redis://default:xxxxxx@localhost:6379/0",
		} {
			if got, ch := r.RedactString("db", "s1", "tools/call", "$.dsn", benign); ch || got != benign {
				t.Fatalf("expected placeholder DB URI %q untouched, got %q", benign, got)
			}
		}
	})

	t.Run("high_entropy_secret_group1_and_fp_guards", func(t *testing.T) {
		// String with JSON/YAML/env assignments preserves keys and quotes.
		yamlStr := "service:\n  api_key: \"K7mP9qR4tW8yZ1bN5vC3jF6hL0sD9aQ2X\"\n  client_secret: Ab3+Cd4/Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv==\n"
		outYAML, chYAML := r.RedactString("cfg", "s1", "tools/call", "$.yaml", yamlStr)
		wantYAML := "service:\n  api_key: \"" + RedactedPlaceholder + "\"\n  client_secret: " + RedactedPlaceholder + "\n"
		if !chYAML || outYAML != wantYAML {
			t.Fatalf("unexpected YAML high-entropy redaction:\ngot:\n%s\nwant:\n%s", outYAML, wantYAML)
		}

		// AWS-style slash-containing secret in JSON string preserves quotes.
		jsonText := `{"access_key":"wJalrXUtnFEMI/K7MDENG/bPxRfiCY9xK2mP7qR4","name":"ok"}`
		outJSONText, chJSONText := r.RedactString("cfg", "s1", "tools/call", "$.text", jsonText)
		wantJSONText := `{"access_key":"` + RedactedPlaceholder + `","name":"ok"}`
		if !chJSONText || outJSONText != wantJSONText {
			t.Fatalf("unexpected JSON-text redaction: got %q, want %q", outJSONText, wantJSONText)
		}

		// Parsed JSON object with secret key also redacts value while keeping key intact.
		outParsed, chParsed, err := r.RedactJSON("cfg", "s1", "tools/call", json.RawMessage(`{"client_secret":"K7mP9qR4tW8yZ1bN5vC3jF6hL0sD9aQ2X","next_page_token":"K7mP9qR4tW8yZ1bN5vC3jF6hL0sD9aQ2X"}`))
		if err != nil || !chParsed {
			t.Fatalf("RedactJSON(client_secret) failed: changed=%v err=%v", chParsed, err)
		}
		var m map[string]string
		if err := json.Unmarshal(outParsed, &m); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if m["client_secret"] != RedactedPlaceholder || m["next_page_token"] != "K7mP9qR4tW8yZ1bN5vC3jF6hL0sD9aQ2X" {
			t.Fatalf("unexpected parsed JSON redaction: %+v", m)
		}

		// Hex digests, UUIDs, file paths, placeholders, low-entropy/identifiers MUST NOT fire.
		benignAssignments := []string{
			`token=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`,
			`secret=550e8400-e29b-41d4-a716-446655440000`,
			`private_key=/usr/local/lib/node_modules/some_package_name/index`,
			`token=src/internal/policy/auth_token_helper`,
			`api_key=sk-proj-your-api-key-placeholder-here`,
			`auth_token=DefaultAuthenticationConfigurationProvider`,
			`client_secret=my_Config_Setting_Name_For_Production`,
			`token=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`,
			`ops_retry_handler=1`,
			`OPENAI_API_KEY="sk-proj-your-api-key-here" AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE"`,
		}
		for _, b := range benignAssignments {
			if got, ch := r.RedactString("cfg", "s1", "tools/call", "$.text", b); ch || got != b {
				t.Fatalf("benign assignment %q falsely redacted -> %q", b, got)
			}
		}
	})

	t.Run("pagination_cursors_inside_string_and_large_1mb_fast_scan", func(t *testing.T) {
		cursorText := `{"next_page_token":"K7mP9qR4tW8yZ1bN5vC3jF6hL0sD9aQ2X","continuation_token":"Ab3+Cd4/Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv==","sync_token":"K7mP9qR4tW8yZ1bN5vC3jF6hL0sD9aQ2X","cursor_token":"K7mP9qR4tW8yZ1bN5vC3jF6hL0sD9aQ2X"}`
		if got, ch := r.RedactString("api", "s1", "tools/call", "$.text", cursorText); ch || got != cursorText {
			t.Fatalf("pagination cursor inside string falsely redacted: changed=%v got=%s", ch, got)
		}

		// Mixed string with pagination cursor AND real api_key must redact only api_key.
		mixedText := `{"next_page_token":"K7mP9qR4tW8yZ1bN5vC3jF6hL0sD9aQ2X","api_key":"K7mP9qR4tW8yZ1bN5vC3jF6hL0sD9aQ2X"}`
		gotMixed, chMixed := r.RedactString("api", "s1", "tools/call", "$.text", mixedText)
		wantMixed := `{"next_page_token":"K7mP9qR4tW8yZ1bN5vC3jF6hL0sD9aQ2X","api_key":"` + RedactedPlaceholder + `"}`
		if !chMixed || gotMixed != wantMixed {
			t.Fatalf("unexpected mixed cursor/api_key redaction: got=%s want=%s", gotMixed, wantMixed)
		}

		// 1 MiB payloads (benign 'A's and 'secret= ' + 'A's + trailing secret) must scan cleanly in < 100ms.
		bigBenign := "secret= " + strings.Repeat("A", 1<<20)
		start := time.Now()
		if got, ch := r.RedactString("perf", "s1", "tools/call", "$.text", bigBenign); ch || len(got) != len(bigBenign) {
			t.Fatalf("1 MiB benign payload unexpectedly changed=%v", ch)
		}
		if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
			t.Fatalf("1 MiB benign RedactString took %v, want < 100ms", elapsed)
		}

		bigWithTailSecret := strings.Repeat("A", 1<<20) + " secret=K7mP9qR4tW8yZ1bN5vC3jF6hL0sD9aQ2X"
		start2 := time.Now()
		gotTail, chTail := r.RedactString("perf", "s1", "tools/call", "$.text", bigWithTailSecret)
		if !chTail || !strings.HasSuffix(gotTail, " secret="+RedactedPlaceholder) {
			t.Fatalf("1 MiB tail secret not redacted properly (changed=%v)", chTail)
		}
		if elapsed := time.Since(start2); elapsed > 100*time.Millisecond {
			t.Fatalf("1 MiB tail secret RedactString took %v, want < 100ms", elapsed)
		}
	})
}

func TestW3A_SEC07_MapKeyRedactionAndCollisionSafety(t *testing.T) {
	var leakPaths []string
	var leakRules []string
	r := NewRedactor([]string{"managed-secret-key-xyz"}, func(ev SecretLeakEvent) {
		leakPaths = append(leakPaths, ev.JSONPath)
		leakRules = append(leakRules, ev.RuleID)
	})

	raw := json.RawMessage(`{
		"ghp_9aBcDeFgHiJkLmNoPqRs": "first",
		"ghp_1zYxWvUtSrQpOnMlKjIh": "second",
		"managed-secret-key-xyz": "third",
		"nested": {
			"sk-proj-a1b2c3d4e5f6g7h8i9j0": "fourth"
		},
		"safe": "ops_dashboard_metrics"
	}`)

	out, changed, err := r.RedactJSON("srv", "sess-key", "tools/call", raw)
	if err != nil || !changed {
		t.Fatalf("RedactJSON failed: changed=%v err=%v", changed, err)
	}

	outStr := string(out)
	for _, secret := range []string{
		"ghp_9aBcDeFgHiJkLmNoPqRs",
		"ghp_1zYxWvUtSrQpOnMlKjIh",
		"managed-secret-key-xyz",
		"sk-proj-a1b2c3d4e5f6g7h8i9j0",
	} {
		if strings.Contains(outStr, secret) {
			t.Fatalf("secret key %q leaked in output: %s", secret, outStr)
		}
	}

	var decoded map[string]any
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("redacted map output invalid JSON: %v (%s)", err, outStr)
	}
	if decoded["safe"] != "ops_dashboard_metrics" {
		t.Fatalf("safe field altered: %+v", decoded)
	}
	// All 3 top-level secret keys must preserve their values without silent overwrite.
	var topVals []string
	for k, v := range decoded {
		if strings.HasPrefix(k, RedactedPlaceholder) {
			s, _ := v.(string)
			topVals = append(topVals, s)
		}
	}
	slices.Sort(topVals)
	if !slices.Equal(topVals, []string{"first", "second", "third"}) {
		t.Fatalf("expected all 3 colliding redacted keys' values preserved, got %v (decoded=%+v)", topVals, decoded)
	}
	nested, ok := decoded["nested"].(map[string]any)
	if !ok || nested[RedactedPlaceholder] != "fourth" {
		t.Fatalf("expected nested secret key redacted with value 'fourth', got %+v", decoded["nested"])
	}
	if !slices.Contains(leakPaths, "$.nested.sk-proj-a1b2c3d4e5f6g7h8i9j0#key") {
		t.Fatalf("expected #key JSONPath in leak events, got %+v", leakPaths)
	}
	if !slices.Contains(leakRules, RuleIDManagedSecret) {
		t.Fatalf("expected MANAGED_SECRET rule event for map key, got %+v", leakRules)
	}
}
