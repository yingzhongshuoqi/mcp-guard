package policy

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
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
