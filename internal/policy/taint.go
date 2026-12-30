package policy

import (
	"fmt"
	"strings"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

const (
	// TaintUntrustedExternal marks sessions that consumed untrusted external content.
	TaintUntrustedExternal uint32 = 1 << 0
	// TaintSensitiveRead marks sessions that read sensitive resources/files.
	TaintSensitiveRead uint32 = 1 << 1
)

// TaintState captures the current taint flags, labels, and monotonic epoch for a session.
type TaintState struct {
	SessionID    string   `json:"session_id"`
	TaintFlags   uint32   `json:"taint_flags"`
	ActiveTaints []string `json:"active_taints"` // e.g. ["TAINT_UNTRUSTED_EXTERNAL"]
	TaintEpoch   int64    `json:"taint_epoch"`
	TaintReason  string   `json:"taint_reason,omitempty"`
}

// IsTainted reports whether any taint flag or label is active on the state.
func (t TaintState) IsTainted() bool {
	return t.TaintFlags != 0 || len(t.ActiveTaints) > 0
}

// ActiveTaintNames returns canonical non-nil taint label strings derived from
// ActiveTaints and TaintFlags.
func ActiveTaintNames(t TaintState) []string {
	seen := make(map[string]struct{}, len(t.ActiveTaints)+2)
	out := make([]string, 0, len(t.ActiveTaints)+2)
	for _, name := range t.ActiveTaints {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	if t.TaintFlags&TaintUntrustedExternal != 0 {
		const label = "TAINT_UNTRUSTED_EXTERNAL"
		if _, ok := seen[label]; !ok {
			seen[label] = struct{}{}
			out = append(out, label)
		}
	}
	if t.TaintFlags&TaintSensitiveRead != 0 {
		const label = "TAINT_SENSITIVE_READ"
		if _, ok := seen[label]; !ok {
			seen[label] = struct{}{}
			out = append(out, label)
		}
	}
	return out
}

// canonicalRiskTag normalizes risk tags and maps deprecated aliases
// ("shell" -> "shell_exec", "filesystem_write" -> "write_fs") so legacy
// policies and tool annotations remain bidirectionally compatible.
func canonicalRiskTag(tag string) string {
	trimmed := strings.TrimSpace(tag)
	switch {
	case strings.EqualFold(trimmed, "shell"):
		return "shell_exec"
	case strings.EqualFold(trimmed, "filesystem_write"):
		return "write_fs"
	default:
		return strings.ToLower(trimmed)
	}
}

// EvaluateTaintForTool evaluates taint policy rules for an allowed tool call.
// When tainted:
//   - Any tag matching taintPolicy.BlockTagsWhenTainted fails closed with -32016.
//   - Any tag matching taintPolicy.RequireHitlTagsWhenTainted or high/critical risk_level
//     sets requireFreshHITL=true so historical scoped_leases are skipped and only
//     single-call HITL approval is permitted.
func EvaluateTaintForTool(taint TaintState, taintPolicy config.TaintPolicyConfig, evalRes *EvalResult) (requireFreshHITL bool, err error) {
	if !taint.IsTainted() {
		return false, nil
	}
	if evalRes == nil {
		return true, nil
	}

	tagSet := make(map[string]struct{}, len(evalRes.Tags))
	for _, tag := range evalRes.Tags {
		norm := canonicalRiskTag(tag)
		if norm != "" {
			tagSet[norm] = struct{}{}
		}
	}

	for _, blocked := range taintPolicy.BlockTagsWhenTainted {
		trimmed := strings.TrimSpace(blocked)
		norm := canonicalRiskTag(trimmed)
		if norm == "" {
			continue
		}
		if _, ok := tagSet[norm]; ok {
			return false, &protocol.ProtocolError{
				Code:    protocol.ErrTaintFlowBlocked,
				Message: fmt.Sprintf("taint flow blocked: tool %q carries blocked tag %q while session is tainted", evalRes.ToolName, trimmed),
			}
		}
	}

	for _, reqTag := range taintPolicy.RequireHitlTagsWhenTainted {
		norm := canonicalRiskTag(reqTag)
		if norm == "" {
			continue
		}
		if _, ok := tagSet[norm]; ok {
			requireFreshHITL = true
			break
		}
	}

	risk := strings.ToLower(strings.TrimSpace(evalRes.RiskLevel))
	if risk == "high" || risk == "critical" {
		requireFreshHITL = true
	}

	return requireFreshHITL, nil
}
