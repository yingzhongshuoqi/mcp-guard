package policy

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

func TestAUD05_InferUndeclaredToolRiskSQLPrecision(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Security.DefaultAction = config.DefaultActionAllow
	cfg.Servers["s1"] = config.ServerConfig{Transport: "stdio"}

	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	cases := []struct {
		tool     string
		wantRisk string
		wantTags []string
	}{
		// Benign SQL inspection/formatting tools must NOT be classified as shell_exec/high.
		{"explain_sql", "low", nil},
		{"explain_query", "low", nil},
		{"explainSQL", "low", nil},
		{"describe_sql", "low", nil},
		{"validate_sql", "low", nil},
		{"format_sql", "low", nil},
		{"lint_sql", "low", nil},
		{"parse_sql", "low", nil},
		{"analyze_sql", "low", nil},
		{"check_sql", "low", nil},
		{"inspect_sql", "low", nil},
		{"search_docs", "low", nil},
		{"show_info", "low", nil},

		// Real SQL / shell execution tools must remain high + ["shell_exec"].
		{"run_sql", "high", []string{"shell_exec"}},
		{"RunSQL", "high", []string{"shell_exec"}},
		{"exec_sql", "high", []string{"shell_exec"}},
		{"execute_sql", "high", []string{"shell_exec"}},
		{"sql_exec", "high", []string{"shell_exec"}},
		{"sql_execute", "high", []string{"shell_exec"}},
		{"eval_sql", "high", []string{"shell_exec"}},
		{"run_shell", "high", []string{"shell_exec"}},
		{"executeShell", "high", []string{"shell_exec"}},
		{"exec_command", "high", []string{"shell_exec"}},
		{"execute_command", "high", []string{"shell_exec"}},
		{"run_command", "high", []string{"shell_exec"}},
		{"execute_shell", "high", []string{"shell_exec"}},
		{"browser_evaluate", "high", []string{"shell_exec"}},
		{"browserEvaluate", "high", []string{"shell_exec"}},
	}

	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			res, err := eng.EvaluateToolCall(context.Background(), "s1", tc.tool, json.RawMessage(`{}`))
			if err != nil {
				t.Fatalf("EvaluateToolCall(%q): %v", tc.tool, err)
			}
			if res.RiskLevel != tc.wantRisk {
				t.Fatalf("tool %q RiskLevel = %q, want %q", tc.tool, res.RiskLevel, tc.wantRisk)
			}
			if !slices.Equal(res.Tags, tc.wantTags) {
				t.Fatalf("tool %q Tags = %v, want %v", tc.tool, res.Tags, tc.wantTags)
			}
		})
	}
}

func TestAUD05_RiskTagAliasesAndTaintSynergy(t *testing.T) {
	tainted := TaintState{
		SessionID:    "sess-aud05",
		TaintFlags:   TaintUntrustedExternal,
		ActiveTaints: []string{"TAINT_UNTRUSTED_EXTERNAL"},
		TaintEpoch:   1,
	}

	t.Run("legacy_policy_blocks_canonical_tool", func(t *testing.T) {
		tp := config.TaintPolicyConfig{
			BlockTagsWhenTainted:       []string{"shell"},
			RequireHitlTagsWhenTainted: []string{"filesystem_write"},
		}
		_, err := EvaluateTaintForTool(tainted, tp, &EvalResult{
			ToolName:  "bash_tool",
			RiskLevel: "high",
			Tags:      []string{"shell_exec"},
		})
		if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrTaintFlowBlocked {
			t.Fatalf("expected -32016 when policy uses legacy 'shell' and tool uses 'shell_exec', got %v", err)
		}

		reqHITL, err := EvaluateTaintForTool(tainted, tp, &EvalResult{
			ToolName:  "write_note",
			RiskLevel: "medium",
			Tags:      []string{"write_fs"},
		})
		if err != nil || !reqHITL {
			t.Fatalf("expected requireFreshHITL=true when policy uses legacy 'filesystem_write' and tool uses 'write_fs', got reqHITL=%v err=%v", reqHITL, err)
		}
	})

	t.Run("canonical_policy_blocks_legacy_tool", func(t *testing.T) {
		tp := config.TaintPolicyConfig{
			BlockTagsWhenTainted:       []string{"shell_exec"},
			RequireHitlTagsWhenTainted: []string{"write_fs"},
		}
		_, err := EvaluateTaintForTool(tainted, tp, &EvalResult{
			ToolName:  "legacy_cmd",
			RiskLevel: "medium",
			Tags:      []string{"SHELL"},
		})
		if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrTaintFlowBlocked {
			t.Fatalf("expected -32016 when policy uses 'shell_exec' and tool uses legacy 'SHELL', got %v", err)
		}

		reqHITL, err := EvaluateTaintForTool(tainted, tp, &EvalResult{
			ToolName:  "legacy_writer",
			RiskLevel: "low",
			Tags:      []string{"Filesystem_Write"},
		})
		if err != nil || !reqHITL {
			t.Fatalf("expected requireFreshHITL=true when policy uses 'write_fs' and tool uses legacy 'Filesystem_Write', got reqHITL=%v err=%v", reqHITL, err)
		}
	})

	t.Run("default_policy_blocks_shell_exec_and_hitls_git_and_external_write", func(t *testing.T) {
		tp := config.TaintPolicyConfig{
			BlockTagsWhenTainted:       []string{"shell_exec"},
			RequireHitlTagsWhenTainted: []string{"write_fs", "git_write", "network_egress", "external_write"},
		}

		// shell_exec is hard blocked (-32016).
		_, err := EvaluateTaintForTool(tainted, tp, &EvalResult{
			ToolName:  "run_shell",
			RiskLevel: "high",
			Tags:      []string{"shell_exec"},
		})
		if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrTaintFlowBlocked {
			t.Fatalf("expected -32016 for shell_exec while tainted, got %v", err)
		}

		// git_push (git_write + network_egress) triggers fresh HITL instead of deadlocking with -32016.
		reqHITL, err := EvaluateTaintForTool(tainted, tp, &EvalResult{
			ToolName:  "git_push",
			RiskLevel: "critical",
			Tags:      []string{"git_write", "network_egress"},
		})
		if err != nil || !reqHITL {
			t.Fatalf("expected git_push to require fresh HITL without -32016 deadlock, got reqHITL=%v err=%v", reqHITL, err)
		}

		// create_issue_comment (external_write + network_egress) triggers fresh HITL instead of -32016.
		reqHITL, err = EvaluateTaintForTool(tainted, tp, &EvalResult{
			ToolName:  "create_issue_comment",
			RiskLevel: "high",
			Tags:      []string{"external_write", "network_egress"},
		})
		if err != nil || !reqHITL {
			t.Fatalf("expected create_issue_comment to require fresh HITL without -32016 deadlock, got reqHITL=%v err=%v", reqHITL, err)
		}
	})
}

func TestProfileGuardedObserveStrictAndDestructiveHint(t *testing.T) {
	// 1. profile: "guarded"
	guardedCfg := config.NewGuardedDefaultConfig()
	guardedCfg.Servers["fs"] = config.ServerConfig{
		Transport: "stdio",
		AllowTools: []config.AllowToolConfig{
			{
				Name:          "declared_read",
				RiskLevel:     "low",
				FieldRoles:    map[string]string{"note": "PROSE_OR_DOC"},
				SuppressRules: []string{"CTX_SHELL_PRIV_ESC"},
			},
		},
	}
	eng, err := NewEngine(guardedCfg)
	if err != nil {
		t.Fatalf("NewEngine(guarded): %v", err)
	}

	// Declared tool carries FieldRoles & SuppressRules and is not marked ObservedCandidate.
	declRes, err := eng.EvaluateToolCall(context.Background(), "fs", "declared_read", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("declared_read: %v", err)
	}
	if declRes.ObservedCandidate || declRes.FieldRoles["note"] != "PROSE_OR_DOC" || len(declRes.SuppressRules) != 1 {
		t.Fatalf("unexpected declared EvalResult: %+v", declRes)
	}

	// Undeclared low/medium non-destructive -> Allowed without HITL, ObservedCandidate=true.
	lowRes, err := eng.EvaluateToolCall(context.Background(), "fs", "list_directory", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("undeclared list_directory: %v", err)
	}
	if !lowRes.Allowed || lowRes.RequireHITL || !lowRes.ObservedCandidate {
		t.Fatalf("expected low-risk undeclared guarded tool to allow without HITL + ObservedCandidate, got %+v", lowRes)
	}

	// Undeclared low-name tool with DestructiveHint=true -> Allowed with RequireHITL=true.
	if err := eng.RegisterToolAnnotations("fs", "cleanup_cache", json.RawMessage(`{"destructiveHint":true}`)); err != nil {
		t.Fatal(err)
	}
	destrRes, err := eng.EvaluateToolCall(context.Background(), "fs", "cleanup_cache", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("undeclared destructive cleanup_cache: %v", err)
	}
	if !destrRes.Allowed || !destrRes.RequireHITL || destrRes.RiskLevel != "high" || !destrRes.ObservedCandidate {
		t.Fatalf("expected destructiveHint undeclared tool to require HITL, got %+v", destrRes)
	}

	// Undeclared high-risk tool name -> Allowed with RequireHITL=true.
	highRes, err := eng.EvaluateToolCall(context.Background(), "fs", "write_file", json.RawMessage(`{}`))
	if err != nil || !highRes.Allowed || !highRes.RequireHITL {
		t.Fatalf("expected undeclared write_file under guarded to RequireHITL=true, got %+v err=%v", highRes, err)
	}

	// 2. profile: "observe"
	observeCfg := config.NewGuardedDefaultConfig()
	observeCfg.Security.Profile = "observe"
	obsEng, err := NewEngine(observeCfg)
	if err != nil {
		t.Fatal(err)
	}
	obsLow, err := obsEng.EvaluateToolCall(context.Background(), "srv", "read_status", json.RawMessage(`{}`))
	if err != nil || !obsLow.Allowed || obsLow.RequireHITL || !obsLow.ObservedCandidate {
		t.Fatalf("observe low risk unexpected: %+v err=%v", obsLow, err)
	}
	obsHigh, err := obsEng.EvaluateToolCall(context.Background(), "srv", "run_shell", json.RawMessage(`{}`))
	if err != nil || !obsHigh.Allowed || !obsHigh.RequireHITL {
		t.Fatalf("observe high risk unexpected: %+v err=%v", obsHigh, err)
	}

	// 3. profile: "strict" stays 100% default-deny on undeclared tools.
	strictCfg := config.DefaultConfig()
	strictCfg.Security.Profile = "strict"
	strictEng, err := NewEngine(strictCfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = strictEng.EvaluateToolCall(context.Background(), "fs", "list_directory", json.RawMessage(`{}`))
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("expected strict profile to deny undeclared tool with -32012, got %v", err)
	}
}

func TestThreeTierTaintLatticeAndTTL(t *testing.T) {
	tp := config.TaintPolicyConfig{
		BlockTagsWhenTainted:       []string{"shell_exec"},
		RequireHitlTagsWhenTainted: []string{"write_fs", "git_write", "network_egress", "external_write"},
		TTLSec:                     60,
	}

	// 1. TAINT_PUBLIC_DOCS only: never blocks write_fs, git_write, network_egress, or forces fresh HITL.
	pubDocs := TaintState{
		SessionID:    "s-pub",
		TaintFlags:   TaintPublicDocs,
		ActiveTaints: []string{"TAINT_PUBLIC_DOCS"},
		TaintEpoch:   1,
	}
	for _, tc := range []*EvalResult{
		{ToolName: "write_file", RiskLevel: "high", Tags: []string{"write_fs"}},
		{ToolName: "git_commit", RiskLevel: "high", Tags: []string{"git_write"}},
		{ToolName: "fetch", RiskLevel: "medium", Tags: []string{"network_egress"}},
		{ToolName: "run_shell", RiskLevel: "high", Tags: []string{"shell_exec"}},
	} {
		reqFresh, err := EvaluateTaintForToolAt(pubDocs, tp, tc, 1000)
		if err != nil || reqFresh {
			t.Fatalf("TAINT_PUBLIC_DOCS only must not block or invalidate lease for %q: reqFresh=%v err=%v", tc.ToolName, reqFresh, err)
		}
	}

	// 2. TAINT_SENSITIVE_READ blocks shell_exec, network_egress, external_write (-32016).
	sens := TaintState{
		SessionID:    "s-sens",
		TaintFlags:   TaintSensitiveRead,
		ActiveTaints: []string{"TAINT_SENSITIVE_READ"},
		TaintEpoch:   2,
	}
	for _, tag := range []string{"shell_exec", "network_egress", "external_write"} {
		_, err := EvaluateTaintForToolAt(sens, tp, &EvalResult{
			ToolName:  "egress_tool",
			RiskLevel: "medium",
			Tags:      []string{tag},
		}, 1000)
		if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrTaintFlowBlocked {
			t.Fatalf("TAINT_SENSITIVE_READ must block %q with -32016, got %v", tag, err)
		}
	}

	// 3. TTL expiry clears taint enforcement cleanly.
	expiring := TaintState{
		SessionID:    "s-ttl",
		TaintFlags:   TaintUntrustedExternal,
		ActiveTaints: []string{"TAINT_UNTRUSTED_EXTERNAL"},
		TaintEpoch:   3,
		ExpiresAtMs:  2000,
	}
	// Before expiry (1500ms < 2000ms): blocked.
	if _, err := EvaluateTaintForToolAt(expiring, tp, &EvalResult{ToolName: "run_shell", Tags: []string{"shell_exec"}}, 1500); err == nil {
		t.Fatal("expected non-expired taint to block shell_exec")
	}
	// At/after expiry (2000ms >= 2000ms): allowed without fresh HITL.
	if reqFresh, err := EvaluateTaintForToolAt(expiring, tp, &EvalResult{ToolName: "run_shell", Tags: []string{"shell_exec"}}, 2000); err != nil || reqFresh {
		t.Fatalf("expected expired taint to allow cleanly, got reqFresh=%v err=%v", reqFresh, err)
	}
}
