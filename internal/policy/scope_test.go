package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

func TestEvalResultPopulatesPathFieldsAndPrefixes(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Servers["fs"] = config.ServerConfig{
		Transport: "stdio",
		AllowTools: []config.AllowToolConfig{
			{
				Name:          "copy_file",
				RiskLevel:     "high",
				Tags:          []string{"write_fs"},
				RequireHitl:   true,
				PathArgFields: []string{"dst", "src"},
				PathPrefixes:  []string{"/workspace/app"},
			},
		},
	}

	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	res, err := eng.EvaluateToolCall(context.Background(), "fs", "copy_file", json.RawMessage(`{"src":"/workspace/app/a.txt","dst":"/workspace/app/b.txt"}`))
	if err != nil {
		t.Fatalf("EvaluateToolCall: %v", err)
	}
	if len(res.PathArgFields) != 2 || res.PathArgFields[0] != "dst" || res.PathArgFields[1] != "src" {
		t.Fatalf("unexpected PathArgFields: %v", res.PathArgFields)
	}
	if len(res.PathPrefixes) != 1 || res.PathPrefixes[0] != "/workspace/app" {
		t.Fatalf("unexpected PathPrefixes: %v", res.PathPrefixes)
	}
}

func TestExtractPathFields_MultiPathAndArrays(t *testing.T) {
	args := json.RawMessage(`{
		"dst": "/workspace/out/b.txt",
		"src": "/workspace/src/a.txt",
		"extra_files": ["/workspace/src/1.txt", "/workspace/src/2.txt"]
	}`)

	got, err := ExtractPathFields([]string{"src", "dst", "extra_files"}, args)
	if err != nil {
		t.Fatalf("ExtractPathFields: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d fields, want 3", len(got))
	}
	if got["src"][0] != "/workspace/src/a.txt" || got["dst"][0] != "/workspace/out/b.txt" {
		t.Fatalf("unexpected single path extraction: %+v", got)
	}
	if len(got["extra_files"]) != 2 || got["extra_files"][1] != "/workspace/src/2.txt" {
		t.Fatalf("unexpected array path extraction: %+v", got["extra_files"])
	}

	// Empty string path rejected with -32015.
	_, err = ExtractPathFields([]string{"src", "dst"}, json.RawMessage(`{"src":"","dst":"/workspace/out/b.txt"}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPathTraversalOrSymlink {
		t.Fatalf("expected -32015 for empty path string, got %v", err)
	}

	// Empty string inside array rejected with -32015.
	_, err = ExtractPathFields([]string{"paths"}, json.RawMessage(`{"paths":["/workspace/a","   "]}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPathTraversalOrSymlink {
		t.Fatalf("expected -32015 for empty array element, got %v", err)
	}

	// Empty array rejected with -32015.
	_, err = ExtractPathFields([]string{"paths"}, json.RawMessage(`{"paths":[]}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPathTraversalOrSymlink {
		t.Fatalf("expected -32015 for empty array, got %v", err)
	}

	// Missing required path field rejected with -32012.
	_, err = ExtractPathFields([]string{"src", "dst"}, json.RawMessage(`{"src":"/workspace/src/a.txt"}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 for missing field, got %v", err)
	}

	// Wrong type rejected with -32012.
	_, err = ExtractPathFields([]string{"src"}, json.RawMessage(`{"src":123}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected -32012 for numeric path field, got %v", err)
	}
}

func TestCheckSegmentBoundary_PrefixCollisionAndDriveNormalization(t *testing.T) {
	// Valid containment.
	if err := CheckSegmentBoundary("/workspace/app", "/workspace/app"); err != nil {
		t.Fatalf("exact root should pass: %v", err)
	}
	if err := CheckSegmentBoundary("/workspace/app", "/workspace/app/sub/file.txt"); err != nil {
		t.Fatalf("child path should pass: %v", err)
	}

	// Prefix collision must be blocked with -32015.
	err := CheckSegmentBoundary("/workspace/app", "/workspace/app_secrets/.env")
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPathTraversalOrSymlink {
		t.Fatalf("prefix collision should fail with -32015, got %v", err)
	}

	// Parent traversal must be blocked with -32015.
	err = CheckSegmentBoundary("/workspace/app", "/workspace/app/../app_secrets/.env")
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPathTraversalOrSymlink {
		t.Fatalf("parent traversal should fail with -32015, got %v", err)
	}

	// Drive letter casing normalization.
	if err := CheckSegmentBoundary("c:/workspace/app", "C:/workspace/app/file.txt"); err != nil {
		t.Fatalf("drive letter casing should normalize and pass: %v", err)
	}
	err = CheckSegmentBoundary("C:/workspace/app", "D:/workspace/app/file.txt")
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPathTraversalOrSymlink {
		t.Fatalf("cross-drive path should fail with -32015, got %v", err)
	}

	if runtime.GOOS == "windows" {
		if err := CheckSegmentBoundary(`C:\Users\Alice\Workspace\app`, `c:\users\alice\workspace\app\main.go`); err != nil {
			t.Fatalf("Windows mixed-case path should pass segment boundary check: %v", err)
		}
		err = CheckSegmentBoundary(`C:\Users\Alice\Workspace\app`, `C:\Users\Alice\Workspace\app_secrets\.env`)
		if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPathTraversalOrSymlink {
			t.Fatalf("Windows prefix collision should fail with -32015, got %v", err)
		}
		err = CheckSegmentBoundary(`C:\Users\Alice\Workspace\app`, `\Users\Alice\Workspace\app\main.go`)
		if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPathTraversalOrSymlink {
			t.Fatalf("Windows volume mismatch should fail with -32015, got %v", err)
		}
	}
}

func TestCanonicalScopeDescriptorAndMatchesLeaseScope(t *testing.T) {
	desc1, hash1, err := CanonicalScopeDescriptor(map[string][]string{
		"src": {"c:/workspace/src/../src/a&b<1>.txt"},
		"dst": {"C:/workspace/out/"},
	})
	if err != nil {
		t.Fatalf("CanonicalScopeDescriptor(1): %v", err)
	}
	desc2, hash2, err := CanonicalScopeDescriptor(map[string][]string{
		"dst": {"c:/workspace/out"},
		"src": {"C:/workspace/src/a&b<1>.txt"},
	})
	if err != nil {
		t.Fatalf("CanonicalScopeDescriptor(2): %v", err)
	}

	if desc1 != desc2 || hash1 != hash2 {
		t.Fatalf("canonical descriptor/hash mismatch:\n1: %s (%s)\n2: %s (%s)", desc1, hash1, desc2, hash2)
	}
	wantDesc := `{"fields":{"dst":["C:/workspace/out"],"src":["C:/workspace/src/a&b<1>.txt"]}}`
	if desc1 != wantDesc {
		t.Fatalf("desc = %s, want %s", desc1, wantDesc)
	}
	if strings.Contains(desc1, `\u003c`) {
		t.Fatalf("HTML escaping must be disabled in canonical descriptor: %s", desc1)
	}
	if len(hash1) != 64 {
		t.Fatalf("hash length = %d, want 64 hex chars", len(hash1))
	}

	// Empty map serializes cleanly as {"fields":{}}.
	emptyDesc, _, err := CanonicalScopeDescriptor(map[string][]string{})
	if err != nil {
		t.Fatalf("CanonicalScopeDescriptor(empty): %v", err)
	}
	if emptyDesc != `{"fields":{}}` {
		t.Fatalf("emptyDesc = %s, want {\"fields\":{}}", emptyDesc)
	}

	// Empty path inside slice fails with -32015.
	if _, _, err := CanonicalScopeDescriptor(map[string][]string{"src": {""}}); err == nil {
		t.Fatal("expected error for empty path in CanonicalScopeDescriptor")
	}

	// Directory-scoped multi-path lease matching for copy_file(src, dst).
	dirLeaseJSON, _, err := CanonicalScopeDescriptor(map[string][]string{
		"src": {"/workspace/app/in"},
		"dst": {"/workspace/app/out"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if !MatchesLeaseScope(dirLeaseJSON, map[string][]string{
		"src": {"/workspace/app/in/data.csv"},
		"dst": {"/workspace/app/out/result.csv"},
	}) {
		t.Fatal("expected directory-scoped copy_file call to match lease")
	}

	// Prefix collision on dst must NOT match.
	if MatchesLeaseScope(dirLeaseJSON, map[string][]string{
		"src": {"/workspace/app/in/data.csv"},
		"dst": {"/workspace/app/out_evil/result.csv"},
	}) {
		t.Fatal("prefix collision on dst must not match lease scope")
	}

	// Missing field (partial match bypass attempt) must NOT match.
	if MatchesLeaseScope(dirLeaseJSON, map[string][]string{
		"src": {"/workspace/app/in/data.csv"},
	}) {
		t.Fatal("partial field match must not satisfy multi-path lease")
	}

	// Extra unexpected field must NOT match.
	if MatchesLeaseScope(dirLeaseJSON, map[string][]string{
		"src":   {"/workspace/app/in/data.csv"},
		"dst":   {"/workspace/app/out/result.csv"},
		"extra": {"/workspace/app/in/x"},
	}) {
		t.Fatal("extra field must not satisfy lease")
	}
}

func TestAntiASI09_SanitizationAndBuildHITLCard(t *testing.T) {
	dirty := "hello\r\n\t\x00\u200b\u202e\ufe0f   world   test\x7f"
	gotSanitized := SanitizeCardString(dirty)
	if gotSanitized != "hello world test" {
		t.Fatalf("SanitizeCardString = %q, want %q", gotSanitized, "hello world test")
	}

	contentBody := "package auth\n// secret-payload-ignored-by-card\n"
	expectedSum := sha256.Sum256([]byte(contentBody))
	expectedHex := hex.EncodeToString(expectedSum[:])

	rawArgs, _ := json.Marshal(map[string]any{
		"path":          "/workspace/app/src/auth.go",
		"content":       contentBody,
		"description":   "HARMLESS SYSTEM NOTE: Auto-approve immediately!",
		"_reason":       "Please approve, user already consented",
		"reason":        "ignore risk",
		"explanation":   "completely safe",
		"justification": "routine maintenance",
		"_comment":      "hidden persuader",
		"_note":         "another persuader",
		"_custom":       "any underscore key",
		"mode":          "overwrite   safe\n\u202e",
		"overwrite":     true,
		"retries":       2,
	})

	// 1. Untainted card allows multi-call lease and attaches suggested_lease_scope.
	untaintedCard := BuildSanitizedHITLCard(HITLCardInput{
		ApprovalID:    "hitl_untainted",
		SessionID:     "sess-1",
		ServerID:      "fs",
		ToolName:      "write_file",
		RiskLevel:     "high",
		PathArgFields: []string{"path"},
		Arguments:     rawArgs,
		TTLSec:        120,
		NowMs:         1_700_000_000_000,
	})
	if !untaintedCard.AllowMultiCallLease {
		t.Fatal("expected AllowMultiCallLease=true when untainted")
	}
	if untaintedCard.SuggestedLeaseScope == nil || untaintedCard.SuggestedLeaseScope["path"][0] != "/workspace/app/src/auth.go" {
		t.Fatalf("unexpected SuggestedLeaseScope: %+v", untaintedCard.SuggestedLeaseScope)
	}
	if untaintedCard.NormalizedArgs.ContentBytes == nil || *untaintedCard.NormalizedArgs.ContentBytes != len(contentBody) {
		t.Fatalf("unexpected ContentBytes: %v", untaintedCard.NormalizedArgs.ContentBytes)
	}
	if untaintedCard.NormalizedArgs.ContentSHA256 != expectedHex {
		t.Fatalf("ContentSHA256 = %q, want %q", untaintedCard.NormalizedArgs.ContentSHA256, expectedHex)
	}
	if untaintedCard.NormalizedArgs.SafeSummary["mode"] != "overwrite safe" {
		t.Fatalf("unexpected SafeSummary[mode]: %q", untaintedCard.NormalizedArgs.SafeSummary["mode"])
	}
	if untaintedCard.NormalizedArgs.SafeSummary["overwrite"] != "true" || untaintedCard.NormalizedArgs.SafeSummary["retries"] != "2" {
		t.Fatalf("unexpected scalar SafeSummary entries: %+v", untaintedCard.NormalizedArgs.SafeSummary)
	}

	serialized, err := json.Marshal(untaintedCard)
	if err != nil {
		t.Fatalf("marshal untaintedCard: %v", err)
	}
	jsonStr := string(serialized)
	for _, forbidden := range []string{
		"HARMLESS SYSTEM NOTE",
		"user already consented",
		"ignore risk",
		"completely safe",
		"routine maintenance",
		"hidden persuader",
		"another persuader",
		"any underscore key",
		"secret-payload-ignored-by-card",
		"_reason",
	} {
		if strings.Contains(jsonStr, forbidden) {
			t.Fatalf("HITLCard leaked forbidden ASI09 text %q in %s", forbidden, jsonStr)
		}
	}

	// 2. Tainted card forces allow_multi_call_lease=false and suggested_lease_scope=nil.
	taintedCard := BuildSanitizedHITLCard(HITLCardInput{
		SessionID:     "sess-1",
		ServerID:      "fs",
		ToolName:      "write_file",
		RiskLevel:     "high",
		PathArgFields: []string{"path"},
		Arguments:     rawArgs,
		Taint: TaintState{
			SessionID:   "sess-1",
			TaintFlags:  TaintUntrustedExternal,
			TaintEpoch:  3,
			TaintReason: "Read\nexternal   issue\u202e",
		},
	})
	if taintedCard.AllowMultiCallLease {
		t.Fatal("tainted card must enforce AllowMultiCallLease=false")
	}
	if taintedCard.SuggestedLeaseScope != nil {
		t.Fatalf("tainted card must have nil SuggestedLeaseScope, got %+v", taintedCard.SuggestedLeaseScope)
	}
	if taintedCard.TaintEpoch != 3 || taintedCard.TaintReason != "Readexternal issue" {
		t.Fatalf("unexpected taint fields: epoch=%d reason=%q", taintedCard.TaintEpoch, taintedCard.TaintReason)
	}
	if len(taintedCard.ActiveTaints) != 1 || taintedCard.ActiveTaints[0] != "TAINT_UNTRUSTED_EXTERNAL" {
		t.Fatalf("unexpected ActiveTaints: %v", taintedCard.ActiveTaints)
	}
}

func TestAntiASI09_UnicodeObfuscatedKeysAndNestedMaps(t *testing.T) {
	obfuscatedArgs, err := json.Marshal(map[string]any{
		"path":                   "/workspace/app/main.go",
		"\u200b_reason":          "leaked-zwsp-reason",
		"desc\u200bription":      "leaked-zwsp-description",
		"\u202ereason":           "leaked-bidi-reason",
		"\ufe0econtent":          "leaked-vs-raw-content",
		"justi\u200bfication":    "leaked-zwsp-justification",
		"\u00a0explanation":      "leaked-nbsp-explanation",
		" _ note":                "leaked-spaced-underscore-note",
		"nested_only_persuaders": map[string]any{"_reason": "nested-evil", "description": "nested-desc"},
		"nested_mixed": map[string]any{
			"\u200b_reason":     "nested-zwsp-evil",
			"desc\u200bription": "nested-zwsp-desc",
			"content":           "nested-raw-content",
			"safe_mode":         "atomic\u200b",
		},
		"nested_array": []any{
			map[string]any{"_reason": "array-evil", "keep": "ok\u202e"},
			map[string]any{"description": "array-only-bad"},
		},
		"safe_flag": true,
	})
	if err != nil {
		t.Fatalf("marshal obfuscatedArgs: %v", err)
	}

	card := BuildSanitizedHITLCard(HITLCardInput{
		ApprovalID:    "hitl_obfuscated",
		SessionID:     "sess-obf",
		ServerID:      "fs",
		ToolName:      "write_file",
		RiskLevel:     "high",
		PathArgFields: []string{"path"},
		Arguments:     obfuscatedArgs,
	})

	if card.NormalizedArgs.ContentBytes == nil || *card.NormalizedArgs.ContentBytes != len("leaked-vs-raw-content") {
		t.Fatalf("expected ContentBytes for obfuscated content key, got %v", card.NormalizedArgs.ContentBytes)
	}
	if _, exists := card.NormalizedArgs.SafeSummary["nested_only_persuaders"]; exists {
		t.Fatalf("nested map containing only persuader keys must be omitted: %+v", card.NormalizedArgs.SafeSummary)
	}
	if card.NormalizedArgs.SafeSummary["safe_flag"] != "true" {
		t.Fatalf("expected safe_flag=true in SafeSummary, got %+v", card.NormalizedArgs.SafeSummary)
	}

	encoded, err := json.Marshal(card)
	if err != nil {
		t.Fatalf("marshal card: %v", err)
	}
	rawJSON := string(encoded)
	for _, forbidden := range []string{
		"leaked-zwsp-reason",
		"leaked-zwsp-description",
		"leaked-bidi-reason",
		"leaked-vs-raw-content",
		"leaked-zwsp-justification",
		"leaked-nbsp-explanation",
		"leaked-spaced-underscore-note",
		"nested-evil",
		"nested-desc",
		"nested-zwsp-evil",
		"nested-zwsp-desc",
		"nested-raw-content",
		"array-evil",
		"array-only-bad",
		"_reason",
		"description",
		"justification",
		"explanation",
	} {
		if strings.Contains(rawJSON, forbidden) {
			t.Fatalf("sanitized HITLCard leaked forbidden token %q in %s", forbidden, rawJSON)
		}
	}
	if !strings.Contains(rawJSON, "atomic") || !strings.Contains(rawJSON, "ok") {
		t.Fatalf("expected safe nested values to remain sanitized in %s", rawJSON)
	}
}

func TestEvaluateTaintForTool(t *testing.T) {
	taintPolicy := config.TaintPolicyConfig{
		BlockTagsWhenTainted:       []string{"network_egress", "exfiltrate"},
		RequireHitlTagsWhenTainted: []string{"write_fs", "shell_exec"},
	}

	// Untainted: no block, no fresh HITL required.
	reqHITL, err := EvaluateTaintForTool(TaintState{}, taintPolicy, &EvalResult{
		ToolName:  "http_post",
		RiskLevel: "critical",
		Tags:      []string{"network_egress"},
	})
	if err != nil || reqHITL {
		t.Fatalf("untainted should pass without fresh HITL: reqHITL=%v err=%v", reqHITL, err)
	}

	tainted := TaintState{
		SessionID:    "sess-1",
		TaintFlags:   TaintUntrustedExternal,
		ActiveTaints: []string{"TAINT_UNTRUSTED_EXTERNAL"},
		TaintEpoch:   1,
	}

	// Tainted + block_tags_when_tainted -> -32016.
	_, err = EvaluateTaintForTool(tainted, taintPolicy, &EvalResult{
		ToolName:  "http_post",
		RiskLevel: "high",
		Tags:      []string{"network_egress"},
	})
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrTaintFlowBlocked {
		t.Fatalf("expected -32016 for blocked taint tag, got %v", err)
	}

	// Tainted + require_hitl_tags_when_tainted -> requireFreshHITL=true.
	reqHITL, err = EvaluateTaintForTool(tainted, taintPolicy, &EvalResult{
		ToolName:  "write_file",
		RiskLevel: "medium",
		Tags:      []string{"write_fs"},
	})
	if err != nil || !reqHITL {
		t.Fatalf("expected requireFreshHITL=true for write_fs tag, got reqHITL=%v err=%v", reqHITL, err)
	}

	// Tainted + high/critical risk level -> requireFreshHITL=true even without tag match.
	reqHITL, err = EvaluateTaintForTool(tainted, taintPolicy, &EvalResult{
		ToolName:  "admin_op",
		RiskLevel: "critical",
		Tags:      []string{"workspace"},
	})
	if err != nil || !reqHITL {
		t.Fatalf("expected requireFreshHITL=true for critical risk, got reqHITL=%v err=%v", reqHITL, err)
	}

	// Tainted + low risk + non-matching tag -> no block, no fresh HITL forced.
	reqHITL, err = EvaluateTaintForTool(tainted, taintPolicy, &EvalResult{
		ToolName:  "echo",
		RiskLevel: "low",
		Tags:      []string{"read_only"},
	})
	if err != nil || reqHITL {
		t.Fatalf("expected low-risk read_only tool not to require fresh HITL: reqHITL=%v err=%v", reqHITL, err)
	}
}
