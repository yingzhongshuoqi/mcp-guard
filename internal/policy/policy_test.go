package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

func envSliceToMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			m[k] = v
		}
	}
	return m
}

func TestBuildChildEnv_StripsHostSecretsAndResolvesPerServer(t *testing.T) {
	t.Setenv("HOST_SUPER_SECRET", "top-secret-host-value")
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_testtoken1234567890")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	t.Setenv("TEST_DOWNSTREAM_KEY", "sk-prod-real-987654321")
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("WARDCAGE_TESTUTIL_STDIO_HELPER", "server")
	t.Setenv("WARDCAGE_M0_ACC_HELPER", "echo")

	cfg := config.DefaultConfig()
	cfg.Servers["srvA"] = config.ServerConfig{
		Transport: "stdio",
		InjectedSecrets: map[string]string{
			"DOWNSTREAM_API_KEY": "env:TEST_DOWNSTREAM_KEY",
			"TINY_FLAG":          "ok", // len < 12 should not be added to secretValues
		},
	}
	// Unrelated server with missing env var must NOT fail srvA env resolution.
	cfg.Servers["srvB"] = config.ServerConfig{
		Transport: "stdio",
		InjectedSecrets: map[string]string{
			"BROKEN_REF": "env:DEFINITELY_UNSET_VAR_FOR_SRVB",
		},
	}

	isolatedHome := filepath.Join(t.TempDir(), "sandbox-srvA")
	env, secrets, err := BuildChildEnv(EnvOptions{
		ServerID:             "srvA",
		Config:               cfg,
		IsolatedHome:         isolatedHome,
		PassthroughAllowlist: []string{"CUSTOM_TEST_PASS"},
		ExplicitEnv:          []string{"EXPLICIT_OPT=hello"},
	})
	if err != nil {
		t.Fatalf("BuildChildEnv(srvA) unexpected error: %v", err)
	}

	envMap := envSliceToMap(env)

	// Host secrets must be 100% stripped.
	for _, forbidden := range []string{"HOST_SUPER_SECRET", "OP_SERVICE_ACCOUNT_TOKEN", "AWS_SECRET_ACCESS_KEY"} {
		if _, exists := envMap[forbidden]; exists {
			t.Fatalf("host secret %q leaked into child environment", forbidden)
		}
	}

	// Minimal baseline checks.
	if envMap["HOME"] != isolatedHome {
		t.Fatalf("HOME = %q, want isolated %q", envMap["HOME"], isolatedHome)
	}
	if envMap["USERPROFILE"] != isolatedHome {
		t.Fatalf("USERPROFILE = %q, want isolated %q", envMap["USERPROFILE"], isolatedHome)
	}
	if envMap["LANG"] == "" {
		t.Fatal("LANG must be populated")
	}
	if runtime.GOOS == "windows" {
		if envMap["SYSTEMROOT"] == "" || envMap["COMSPEC"] == "" {
			t.Fatalf("expected Windows essentials SYSTEMROOT and COMSPEC in env, got %v", envMap)
		}
	}

	// Test helper allowlist and explicit env checks.
	if envMap["GO_WANT_HELPER_PROCESS"] != "1" {
		t.Fatalf("GO_WANT_HELPER_PROCESS = %q, want 1", envMap["GO_WANT_HELPER_PROCESS"])
	}
	if envMap["WARDCAGE_TESTUTIL_STDIO_HELPER"] != "server" {
		t.Fatalf("WARDCAGE_TESTUTIL_STDIO_HELPER = %q, want server", envMap["WARDCAGE_TESTUTIL_STDIO_HELPER"])
	}
	if envMap["WARDCAGE_M0_ACC_HELPER"] != "echo" {
		t.Fatalf("WARDCAGE_M0_ACC_HELPER = %q, want echo", envMap["WARDCAGE_M0_ACC_HELPER"])
	}
	if envMap["EXPLICIT_OPT"] != "hello" {
		t.Fatalf("EXPLICIT_OPT = %q, want hello", envMap["EXPLICIT_OPT"])
	}

	// Injected secret and secretValues checks.
	if envMap["DOWNSTREAM_API_KEY"] != "sk-prod-real-987654321" {
		t.Fatalf("DOWNSTREAM_API_KEY = %q, want injected value", envMap["DOWNSTREAM_API_KEY"])
	}
	if len(secrets) != 1 || secrets[0] != "sk-prod-real-987654321" {
		t.Fatalf("secretValues = %v, want [sk-prod-real-987654321]", secrets)
	}

	// Resolving srvB must fail because its env:<VAR> is missing.
	if _, _, err := BuildChildEnv(EnvOptions{ServerID: "srvB", Config: cfg}); err == nil {
		t.Fatal("expected error for srvB with unset injected_secrets env var, got nil")
	}

	// PassthroughAllowlist check.
	t.Setenv("CUSTOM_TEST_PASS", "allowed-val")
	env2, _, err := BuildChildEnv(EnvOptions{
		ServerID:             "srvA",
		Config:               cfg,
		PassthroughAllowlist: []string{"CUSTOM_TEST_PASS"},
	})
	if err != nil {
		t.Fatalf("BuildChildEnv with passthrough error: %v", err)
	}
	if envSliceToMap(env2)["CUSTOM_TEST_PASS"] != "allowed-val" {
		t.Fatalf("CUSTOM_TEST_PASS was not passed through")
	}

	// Verify real host HOME is not copied.
	hostHome, _ := os.UserHomeDir()
	if hostHome != "" && envMap["HOME"] == hostHome {
		t.Fatalf("child HOME %q must not equal host home %q", envMap["HOME"], hostHome)
	}
}

func TestAhoCorasick_OverlappingAdjacentAndUTF8(t *testing.T) {
	ac := NewAhoCorasick([]string{
		"secret123",
		"12345",
		"secret",
		"密钥A",
		"钥AB",
		"",
	})
	if ac.PatternCount() != 5 {
		t.Fatalf("PatternCount = %d, want 5", ac.PatternCount())
	}

	input := "prefix secret12345 middle 密钥AB suffix secretsecret"
	matches := ac.FindAll(input)
	if len(matches) < 5 {
		t.Fatalf("expected >=5 overlapping/UTF-8 matches, got %+v", matches)
	}

	// Verify exact byte slices match pattern strings.
	seen := make(map[string]int)
	for _, m := range matches {
		if got := input[m.Start:m.End]; got != m.Pattern {
			t.Fatalf("match slice %q != pattern %q", got, m.Pattern)
		}
		seen[m.Pattern]++
	}
	for _, want := range []string{"secret", "secret123", "12345", "密钥A", "钥AB"} {
		if seen[want] == 0 {
			t.Fatalf("expected pattern %q in matches %+v", want, matches)
		}
	}
	if seen["secret"] != 3 {
		t.Fatalf("expected 3 matches of 'secret', got %d", seen["secret"])
	}
}

func TestRedactor_ManagedSecretsRegexAndJSONLeaves(t *testing.T) {
	var events []SecretLeakEvent
	redactor := NewRedactor([]string{
		"my-managed-secret-xyz",
		"managed-secret-xyz-ext", // overlaps with first pattern
		"中文密码Token99",
	}, func(ev SecretLeakEvent) {
		events = append(events, ev)
	})

	raw := json.RawMessage(`{
		"content": [
			{"type": "text", "text": "overlap=my-managed-secret-xyz-ext utf8=中文密码Token99"},
			{"type": "text", "text": "aws=AKIA47CR9X2M8Q5ZLPNW gh=ghp_1234567890abcdef pat=github_pat_1234567890abcdefgh sk=sk-proj-abc1234567890 ops=ops_eyJ0b2tlbl9pZCI6IjEyMzQ1Njc4OTAifQ_mock12"}
		],
		"count": 9007199254740993,
		"ok": true,
		"meta": null
	}`)

	out, changed, err := redactor.RedactJSON("api_proxy", "sess-1", "tools/call", raw)
	if err != nil {
		t.Fatalf("RedactJSON error: %v", err)
	}
	if !changed {
		t.Fatal("expected RedactJSON changed=true")
	}

	outStr := string(out)
	for _, secret := range []string{
		"my-managed-secret-xyz",
		"managed-secret-xyz-ext",
		"中文密码Token99",
		"AKIA47CR9X2M8Q5ZLPNW",
		"ghp_1234567890abcdef",
		"github_pat_1234567890abcdefgh",
		"sk-proj-abc1234567890",
		"ops_eyJ0b2tlbl9pZCI6IjEyMzQ1Njc4OTAifQ_mock12",
	} {
		if strings.Contains(outStr, secret) {
			t.Fatalf("redacted output still contains secret %q: %s", secret, outStr)
		}
	}
	if strings.Count(outStr, RedactedPlaceholder) != 7 {
		t.Fatalf("expected 7 placeholders (overlapping managed secrets merged), got %d in %s", strings.Count(outStr, RedactedPlaceholder), outStr)
	}
	if !strings.Contains(outStr, "9007199254740993") || !strings.Contains(outStr, `"ok":true`) || !strings.Contains(outStr, `"meta":null`) {
		t.Fatalf("non-string JSON structures altered unexpectedly: %s", outStr)
	}

	if len(events) == 0 {
		t.Fatal("expected SecretLeakEvent callbacks")
	}
	for _, ev := range events {
		if ev.ServerID != "api_proxy" || ev.SessionID != "sess-1" || ev.Method != "tools/call" {
			t.Fatalf("unexpected event metadata: %+v", ev)
		}
		if ev.RuleID == "" || ev.JSONPath == "" {
			t.Fatalf("expected RuleID and JSONPath on event: %+v", ev)
		}
	}

	// Clean JSON returns original slice unmodified (changed=false).
	clean := json.RawMessage(`{"status":"ok","n":42}`)
	outClean, changedClean, err := redactor.RedactJSON("api_proxy", "sess-1", "tasks/get", clean)
	if err != nil || changedClean || string(outClean) != string(clean) {
		t.Fatalf("expected clean JSON unmodified: out=%s changed=%v err=%v", outClean, changedClean, err)
	}

	// Envelope redaction across error and result.
	env := &protocol.JSONRPCEnvelope{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Error:   json.RawMessage(`{"code":-32000,"message":"boom sk-ant-api03-secretvalue12345","data":{"detail":"ops_eyJzZWNyZXRfaWQiOiJhYmNkZWZnaGlqIn0_mock99"}}`),
	}
	envChanged, err := redactor.RedactEnvelope("api_proxy", "sess-2", "tasks/result", env)
	if err != nil || !envChanged {
		t.Fatalf("RedactEnvelope failed: changed=%v err=%v", envChanged, err)
	}
	if strings.Contains(string(env.Error), "sk-ant-api03-") || strings.Contains(string(env.Error), "ops_eyJzZWNyZXRfaWQiOiJhYmNkZWZnaGlqIn0_mock99") {
		t.Fatalf("error envelope still contains secret: %s", string(env.Error))
	}
}

func TestRedactor_AUD06_BenignIdentifiersPlaceholdersAndShortEnv(t *testing.T) {
	var leakCount int
	redactor := NewRedactor([]string{"AKIAIOSFODNN7EXAMPLE-managed-exact"}, func(SecretLeakEvent) {
		leakCount++
	})

	benignInputs := []string{
		"metrics=ops_dashboard_metrics loader=ops_config_loader handler=ops_retry_handler",
		"aws_doc=AKIAIOSFODNN7EXAMPLE aws_doc2=AKIAI44QH8DHBEXAMPLE aws_doc3=AKIA123456789EXAMPLE",
		"rep1=sk-xxxxxxxxxxxxxxxxxxxx rep2=ghp_xxxxxxxxxxxxxxxxxxxx rep3=AKIA0000000000000000 rep4=sk-abababababababab rep5=sk-xxxxxxxxxxxxxxxxxxxxxxxx rep6=sk-test-xxxxxxxxxxxxxxxx",
		"ph1=sk-proj-your-api-key-here ph2=sk-YOUR_API_KEY_HERE ph3=ghp_YOUR_TOKEN_HERE ph4=YOUR_API_KEY_HERE ph5=sk-my-example-key",
		"ph5=sk-placeholder123456 ph6=ghp_dummy_token_val ph7=sk-ant-api03-replace_with_real_key",
		"short_env=prod port=8080 flag=true short_val=test-val",
	}
	for _, in := range benignInputs {
		out, changed := redactor.RedactString("srv", "sess-1", "tools/call", "$.result.text", in)
		if changed || out != in {
			t.Fatalf("expected benign input %q NOT to be redacted, got %q (changed=%v)", in, out, changed)
		}
	}
	if leakCount != 0 {
		t.Fatalf("expected 0 leak events for benign inputs, got %d", leakCount)
	}

	// Managed Aho-Corasick secret MUST still be redacted even if it contains placeholder words.
	outManaged, changedManaged := redactor.RedactString("srv", "sess-1", "tools/call", "$.result.text", "exact=AKIAIOSFODNN7EXAMPLE-managed-exact")
	if !changedManaged || strings.Contains(outManaged, "AKIAIOSFODNN7EXAMPLE-managed-exact") {
		t.Fatalf("expected exact managed secret to be redacted, got %q", outManaged)
	}

	// Real high-entropy secrets (including bypass probes with trailing EXAMPLE, placeholder words, or low-entropy padding) MUST still be redacted.
	realSecrets := []string{
		"AKIA47CR9X2M8Q5ZLPNW",
		"AKIA8F3K9L2M4N6P7Q8R",
		"AKIA47CR9X2M8Q5ZLPNWEXAMPLE",
		"ghp_9aBcDeFgHiJkLmNoPqRs",
		"ghp_9aBcDeFgHiJkLmNoPqRsTuVwXyZ_example",
		"github_pat_11ABCDEFG_0123456789abcdef",
		"github_pat_11ABCDEFG0123456789_dummy",
		"sk-proj-a1b2c3d4e5f6g7h8",
		"sk-proj-a1b2c3d4e5f6g7h8i9j0-placeholder",
		"sk-ant-api03-z9y8x7w6v5u4t3s2",
		"ops_eyJ0b2tlbl9pZCI6IjEyMzQ1Njc4OTAifQ_mock12",
		"ops_eyJ0b2tlbl9pZCI6IjEyMzQ1Njc4OTAifQ_mock12_example",
		"sk-proj-a1b2c3d4e5f6g7h8i9j0" + strings.Repeat("a", 80),
		"sk-proj-a1b2c3d4e5f6" + strings.Repeat("a", 80),
		"ghp_9aBcDeFgHiJkLmNoPqRs" + strings.Repeat("0", 80),
	}
	for _, sec := range realSecrets {
		out, changed := redactor.RedactString("srv", "sess-1", "tools/call", "$.result.text", "val="+sec)
		if !changed || strings.Contains(out, sec) || !strings.Contains(out, RedactedPlaceholder) {
			t.Fatalf("expected real secret %q to be redacted, got %q (changed=%v)", sec, out, changed)
		}
	}

	// ResolveServerSecrets threshold >= 12 bytes.
	cfg := config.DefaultConfig()
	cfg.Servers["s1"] = config.ServerConfig{
		Transport: "stdio",
		InjectedSecrets: map[string]string{
			"SHORT_BOOL":   "true",
			"SHORT_ENV":    "prod",
			"SHORT_PORT":   "8080",
			"SHORT_8":      "test-val",
			"SHORT_11":     "elevenchars",
			"VALID_12":     "twelve-chars",
			"VALID_LONGER": "long-managed-secret-value",
		},
	}
	resolved, secretVals, err := ResolveServerSecrets(cfg, "s1", nil)
	if err != nil {
		t.Fatalf("ResolveServerSecrets: %v", err)
	}
	if len(resolved) != 7 {
		t.Fatalf("expected all 7 env vars resolved for child process, got %d", len(resolved))
	}
	if len(secretVals) != 2 || secretVals[0] != "twelve-chars" || secretVals[1] != "long-managed-secret-value" {
		t.Fatalf("expected only >= 12 byte secrets in secretValues, got %v", secretVals)
	}
}

func TestEngine_DefaultDeny_SchemaMerge_And_CEL(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Servers["fs"] = config.ServerConfig{
		Transport: "stdio",
		AllowTools: []config.AllowToolConfig{
			{
				Name:        "write_file",
				RiskLevel:   "high",
				Tags:        []string{"write_fs", "workspace"},
				RequireHitl: true,
				CelCondition: `server_id == "fs" && tool == "write_file" && risk_level == "high" && "write_fs" in tags && !args.path.contains(".ssh") && args.count <= 10`,
				SchemaOverrides: map[string]any{
					"properties": map[string]any{
						"path": map[string]any{
							"maxLength": 64,
						},
					},
					"additionalProperties": false,
				},
			},
			{
				Name:         "ping",
				RiskLevel:    "low",
				CelCondition: `tool == "ping" && size(args) == 0`,
			},
		},
	}

	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	// Register upstream inputSchema and verify recursive deep merge keeps base properties + applies overrides.
	upstreamSchema := json.RawMessage(`{
		"type": "object",
		"required": ["path", "count"],
		"properties": {
			"path": {"type": "string", "minLength": 1},
			"count": {"type": "integer", "minimum": 1}
		}
	}`)
	if err := eng.RegisterToolSchema("fs", "write_file", upstreamSchema); err != nil {
		t.Fatalf("RegisterToolSchema failed: %v", err)
	}

	// 1. Default-deny blocks unlisted tool.
	_, err = eng.EvaluateToolCall(context.Background(), "fs", "exec_cmd", json.RawMessage(`{}`))
	pe, ok := protocol.AsProtocolError(err)
	if !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected ErrPolicyDenied (-32012) for unlisted tool, got %v", err)
	}

	// 2. Valid arguments pass both merged JSON Schema and CEL.
	res, err := eng.EvaluateToolCall(context.Background(), "fs", "write_file", json.RawMessage(`{"path":"/workspace/a.txt","count":5}`))
	if err != nil {
		t.Fatalf("expected valid write_file call to pass, got %v", err)
	}
	if !res.Allowed || !res.RequireHITL || res.RiskLevel != "high" {
		t.Fatalf("unexpected EvalResult: %+v", res)
	}

	// 3. Base schema constraint (required/type) still enforced after merge.
	_, err = eng.EvaluateToolCall(context.Background(), "fs", "write_file", json.RawMessage(`{"path":"/workspace/a.txt"}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 for missing required field, got %v", err)
	}

	// 4. Merged schema_overrides (maxLength + additionalProperties:false) enforced.
	_, err = eng.EvaluateToolCall(context.Background(), "fs", "write_file", json.RawMessage(`{"path":"/workspace/a.txt","count":2,"extra":true}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 for additionalProperties:false override, got %v", err)
	}
	longPath := "/" + strings.Repeat("a", 70)
	_, err = eng.EvaluateToolCall(context.Background(), "fs", "write_file", json.RawMessage(fmt.Sprintf(`{"path":%q,"count":2}`, longPath)))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 for maxLength override, got %v", err)
	}

	// 5. CEL condition rejects .ssh path and count > 10.
	_, err = eng.EvaluateToolCall(context.Background(), "fs", "write_file", json.RawMessage(`{"path":"/home/user/.ssh/id_rsa","count":2}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 for .ssh CEL denial, got %v", err)
	}
	_, err = eng.EvaluateToolCall(context.Background(), "fs", "write_file", json.RawMessage(`{"path":"/workspace/a.txt","count":20}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 for count > 10 CEL denial, got %v", err)
	}

	// 6. Absent and null arguments must be treated as {} for both jsonschema and CEL.
	if err := eng.RegisterToolSchema("fs", "ping", json.RawMessage(`{"type":"object"}`)); err != nil {
		t.Fatalf("RegisterToolSchema(ping) failed: %v", err)
	}
	if _, err := eng.EvaluateToolCall(context.Background(), "fs", "ping", nil); err != nil {
		t.Fatalf("expected absent arguments to normalize to {}, got %v", err)
	}
	if _, err := eng.EvaluateToolCall(context.Background(), "fs", "ping", json.RawMessage(`null`)); err != nil {
		t.Fatalf("expected null arguments to normalize to {}, got %v", err)
	}
}

func TestEngine_InvalidStartupConfigsAndCELTimeoutFailClosed(t *testing.T) {
	// Invalid CEL expression fails fast in NewEngine.
	badCELCfg := config.DefaultConfig()
	badCELCfg.Servers["s"] = config.ServerConfig{
		AllowTools: []config.AllowToolConfig{{
			Name:         "t",
			CelCondition: `args.x +`,
		}},
	}
	if _, err := NewEngine(badCELCfg); err == nil {
		t.Fatal("expected NewEngine to fail on invalid CEL syntax")
	}

	// Invalid standalone schema_overrides fails fast in NewEngine.
	badSchemaCfg := config.DefaultConfig()
	badSchemaCfg.Servers["s"] = config.ServerConfig{
		AllowTools: []config.AllowToolConfig{{
			Name: "t",
			SchemaOverrides: map[string]any{
				"type": 12345, // invalid JSON Schema "type"
			},
		}},
	}
	if _, err := NewEngine(badSchemaCfg); err == nil {
		t.Fatal("expected NewEngine to fail on invalid schema_overrides")
	}

	// Expensive CEL comprehension must time out within ~5ms and fail closed (-32012).
	var outerNums []string
	for i := 0; i < 40; i++ {
		outerNums = append(outerNums, fmt.Sprintf("%d", i))
	}
	var innerNums []string
	for i := 0; i < 500; i++ {
		innerNums = append(innerNums, fmt.Sprintf("%d", i))
	}
	outerExpr := "[" + strings.Join(outerNums, ",") + "]"
	innerChunk := "[" + strings.Join(innerNums, ",") + "]"
	// 10x concatenation -> 5,000 inner elements; 40 * 5,000 = 200,000 iterations (>5ms on both race and non-race),
	// while post-interrupt worst case is bounded to 40 * 100 = 4,000 iterations (<20ms).
	innerExpr := "(" + strings.Repeat(innerChunk+"+", 9) + innerChunk + ")"
	heavyExpr := fmt.Sprintf(`%s.all(a, %s.all(b, a + b >= 0))`, outerExpr, innerExpr)

	slowCfg := config.DefaultConfig()
	slowCfg.Servers["s"] = config.ServerConfig{
		AllowTools: []config.AllowToolConfig{{
			Name:         "heavy",
			CelCondition: heavyExpr,
		}},
	}
	eng, err := NewEngine(slowCfg)
	if err != nil {
		t.Fatalf("NewEngine(slowCfg) failed: %v", err)
	}

	start := time.Now()
	_, err = eng.EvaluateToolCall(context.Background(), "s", "heavy", json.RawMessage(`{}`))
	elapsed := time.Since(start)
	pe, ok := protocol.AsProtocolError(err)
	if !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 on CEL 5ms timeout, got %v", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("CEL evaluation took %v, expected fast 5ms interruption", elapsed)
	}

	// Cancelled caller context also fails closed (-32012).
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = eng.EvaluateToolCall(cancelledCtx, "s", "heavy", json.RawMessage(`{}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 on cancelled context, got %v", err)
	}

	// Pathological nested small comprehensions (<100 elements per level, 50^4 = 6.25M iterations)
	// must also interrupt promptly at 5ms and fail closed (-32012).
	var smallNums []string
	for i := 1; i <= 50; i++ {
		smallNums = append(smallNums, fmt.Sprintf("%d", i))
	}
	smallList := "[" + strings.Join(smallNums, ",") + "]"
	nestedSmallExpr := fmt.Sprintf(
		`%s.all(a, %s.all(b, %s.all(c, %s.all(d, a + b + c + d >= 0))))`,
		smallList, smallList, smallList, smallList,
	)
	nestedCfg := config.DefaultConfig()
	nestedCfg.Servers["s"] = config.ServerConfig{
		AllowTools: []config.AllowToolConfig{{
			Name:         "nested_small",
			CelCondition: nestedSmallExpr,
		}},
	}
	nestedEng, err := NewEngine(nestedCfg)
	if err != nil {
		t.Fatalf("NewEngine(nestedCfg) failed: %v", err)
	}
	nestedStart := time.Now()
	_, err = nestedEng.EvaluateToolCall(context.Background(), "s", "nested_small", json.RawMessage(`{}`))
	nestedElapsed := time.Since(nestedStart)
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 on nested small comprehension timeout, got %v", err)
	}
	if nestedElapsed > 500*time.Millisecond {
		t.Fatalf("nested small CEL evaluation took %v, expected prompt 5ms interruption", nestedElapsed)
	}
}

type stubHITLApprover struct {
	approve bool
	err     error
	lastReq ReverseRequestInfo
}

func (s *stubHITLApprover) ApproveReverseRequest(_ context.Context, req ReverseRequestInfo) (bool, error) {
	s.lastReq = req
	return s.approve, s.err
}

func TestReverseRequests_DenyAndHITL(t *testing.T) {
	if !IsGovernedReverseMethod("sampling/createMessage") || !IsGovernedReverseMethod("elicitation/create") {
		t.Fatal("expected sampling/createMessage and elicitation/create to be governed")
	}
	if IsGovernedReverseMethod("tools/call") {
		t.Fatal("tools/call is not a reverse method")
	}

	// Default empty reverse_requests must deny with -32012.
	defaultSrv := config.ServerConfig{}
	err := EvaluateReverseRequest(context.Background(), defaultSrv, "srv", "sess-1", "sampling/createMessage", json.RawMessage(`{}`), nil)
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 for default sampling deny, got %v", err)
	}
	err = EvaluateReverseRequest(context.Background(), defaultSrv, "srv", "sess-1", "elicitation/create", json.RawMessage(`{}`), nil)
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 for default elicitation deny, got %v", err)
	}

	hitlSrv := config.ServerConfig{
		ReverseRequests: config.ReverseRequestsConfig{
			Sampling:    "deny",
			Elicitation: "hitl",
		},
	}

	// nil approver under hitl -> -32013.
	err = EvaluateReverseRequest(context.Background(), hitlSrv, "srv", "sess-1", "elicitation/create", json.RawMessage(`{"prompt":"hi"}`), nil)
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrHITLTimeoutOrRejected {
		t.Fatalf("expected -32013 for nil approver, got %v", err)
	}

	// Rejected by approver -> -32013.
	rejecter := &stubHITLApprover{approve: false}
	err = EvaluateReverseRequest(context.Background(), hitlSrv, "srv", "sess-1", "elicitation/create", json.RawMessage(`{"prompt":"hi"}`), rejecter)
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrHITLTimeoutOrRejected {
		t.Fatalf("expected -32013 for rejected HITL, got %v", err)
	}

	// Timeout / error by approver -> -32013.
	timeoutApprover := &stubHITLApprover{err: errors.New("hitl deadline exceeded")}
	err = EvaluateReverseRequest(context.Background(), hitlSrv, "srv", "sess-1", "elicitation/create", json.RawMessage(`{"prompt":"hi"}`), timeoutApprover)
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrHITLTimeoutOrRejected {
		t.Fatalf("expected -32013 for HITL error/timeout, got %v", err)
	}

	// Approved by approver -> nil.
	approver := &stubHITLApprover{approve: true}
	err = EvaluateReverseRequest(context.Background(), hitlSrv, "srv", "sess-1", "elicitation/create", json.RawMessage(`{"prompt":"confirm"}`), approver)
	if err != nil {
		t.Fatalf("expected nil on approved HITL, got %v", err)
	}
	if approver.lastReq.ServerID != "srv" || approver.lastReq.SessionID != "sess-1" || approver.lastReq.Method != "elicitation/create" {
		t.Fatalf("unexpected ReverseRequestInfo passed to approver: %+v", approver.lastReq)
	}
}

func TestExtractPathFieldsWithOptional(t *testing.T) {
	// Missing optional field does NOT fail (-32012); required field still enforced.
	got, err := ExtractPathFieldsWithOptional([]string{"path"}, []string{"repo_path", "target_dir"}, json.RawMessage(`{"path":"/workspace/a.txt"}`))
	if err != nil {
		t.Fatalf("ExtractPathFieldsWithOptional omitted optional failed: %v", err)
	}
	if len(got) != 1 || got["path"][0] != "/workspace/a.txt" {
		t.Fatalf("unexpected result: %+v", got)
	}

	// Present optional field is extracted and validated strictly.
	got2, err := ExtractPathFieldsWithOptional([]string{"path"}, []string{"repo_path"}, json.RawMessage(`{"path":"/workspace/a.txt","repo_path":"/workspace/repo"}`))
	if err != nil {
		t.Fatalf("ExtractPathFieldsWithOptional present optional failed: %v", err)
	}
	if len(got2) != 2 || got2["repo_path"][0] != "/workspace/repo" {
		t.Fatalf("unexpected result with present optional: %+v", got2)
	}

	// Present empty optional field fails with -32015.
	_, err = ExtractPathFieldsWithOptional(nil, []string{"repo_path"}, json.RawMessage(`{"repo_path":"  "}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPathTraversalOrSymlink {
		t.Fatalf("expected -32015 for empty optional path, got %v", err)
	}

	// Present non-string optional field fails with -32012.
	_, err = ExtractPathFieldsWithOptional(nil, []string{"repo_path"}, json.RawMessage(`{"repo_path":42}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 for invalid optional path type, got %v", err)
	}
}
