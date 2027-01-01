package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

const (
	// TaintUntrustedExternal marks sessions that consumed untrusted external content.
	TaintUntrustedExternal uint32 = 1 << 0
	// TaintSensitiveRead marks sessions that read sensitive resources/files.
	TaintSensitiveRead uint32 = 1 << 1
	// TaintPublicDocs marks sessions that read public technical documentation/search results.
	TaintPublicDocs uint32 = 1 << 2
)

var (
	defaultUntrustedBlockTags = []string{"shell_exec"}
	defaultUntrustedHITLTags  = []string{"write_fs", "git_write", "network_egress", "external_write"}
	sensitiveReadBlockTags    = []string{"shell_exec", "network_egress", "external_write"}
)

// TaintState captures the current taint flags, labels, monotonic epoch, and optional expiry for a session.
type TaintState struct {
	SessionID    string   `json:"session_id"`
	TaintFlags   uint32   `json:"taint_flags"`
	ActiveTaints []string `json:"active_taints"` // e.g. ["TAINT_UNTRUSTED_EXTERNAL"]
	TaintEpoch   int64    `json:"taint_epoch"`
	TaintReason  string   `json:"taint_reason,omitempty"`
	ExpiresAtMs  int64    `json:"expires_at_ms,omitempty"`
}

// IsExpiredAt reports whether ExpiresAtMs is set and has elapsed at nowMs.
func (t TaintState) IsExpiredAt(nowMs int64) bool {
	return t.ExpiresAtMs > 0 && nowMs >= t.ExpiresAtMs
}

// IsTaintedAt reports whether any non-expired taint flag or label is active at nowMs.
func (t TaintState) IsTaintedAt(nowMs int64) bool {
	if t.IsExpiredAt(nowMs) {
		return false
	}
	return t.TaintFlags != 0 || len(t.ActiveTaints) > 0
}

// IsTainted reports whether any non-expired taint flag or label is active on the state.
func (t TaintState) IsTainted() bool {
	if t.ExpiresAtMs > 0 {
		return t.IsTaintedAt(time.Now().UnixMilli())
	}
	return t.TaintFlags != 0 || len(t.ActiveTaints) > 0
}

// ActiveTaintNames returns canonical non-nil taint label strings derived from
// ActiveTaints and TaintFlags.
func ActiveTaintNames(t TaintState) []string {
	seen := make(map[string]struct{}, len(t.ActiveTaints)+3)
	out := make([]string, 0, len(t.ActiveTaints)+3)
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
	if t.TaintFlags&TaintPublicDocs != 0 {
		const label = "TAINT_PUBLIC_DOCS"
		if _, ok := seen[label]; !ok {
			seen[label] = struct{}{}
			out = append(out, label)
		}
	}
	return out
}

func effectiveTaintFlags(t TaintState) (flags uint32, hasOtherLabel bool) {
	flags = t.TaintFlags
	for _, name := range t.ActiveTaints {
		u := strings.ToUpper(strings.TrimSpace(name))
		switch u {
		case "":
		case "TAINT_UNTRUSTED_EXTERNAL":
			flags |= TaintUntrustedExternal
		case "TAINT_SENSITIVE_READ":
			flags |= TaintSensitiveRead
		case "TAINT_PUBLIC_DOCS":
			flags |= TaintPublicDocs
		default:
			hasOtherLabel = true
		}
	}
	return flags, hasOtherLabel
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

// EvaluateTaintForTool evaluates 3-tier taint policy rules for an allowed tool call
// at the current wall-clock time.
func EvaluateTaintForTool(taint TaintState, taintPolicy config.TaintPolicyConfig, evalRes *EvalResult) (requireFreshHITL bool, err error) {
	return EvaluateTaintForToolAt(taint, taintPolicy, evalRes, time.Now().UnixMilli())
}

// EvaluateTaintForToolAt evaluates 3-tier taint policy rules at nowMs:
//   - Expired taint (ExpiresAtMs > 0 && nowMs >= ExpiresAtMs) -> allowed without fresh HITL.
//   - TAINT_PUBLIC_DOCS only -> allowed (no block, no lease invalidation).
//   - TAINT_UNTRUSTED_EXTERNAL -> enforces block_tags_when_tainted (default ["shell_exec"])
//     and require_hitl_tags_when_tainted (default ["write_fs","git_write","network_egress","external_write"]).
//   - TAINT_SENSITIVE_READ -> blocks shell_exec, network_egress, external_write (-32016)
//     in addition to configured taintPolicy rules.
func EvaluateTaintForToolAt(taint TaintState, taintPolicy config.TaintPolicyConfig, evalRes *EvalResult, nowMs int64) (requireFreshHITL bool, err error) {
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	if !taint.IsTaintedAt(nowMs) {
		return false, nil
	}

	flags, hasOtherLabel := effectiveTaintFlags(taint)
	// Tier 1: TAINT_PUBLIC_DOCS only (neither untrusted external nor sensitive read nor custom taint).
	if flags == TaintPublicDocs && !hasOtherLabel {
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

	// Tier 3: TAINT_SENSITIVE_READ blocks sensitive exfiltration / shell paths.
	if flags&TaintSensitiveRead != 0 {
		for _, blocked := range sensitiveReadBlockTags {
			if _, ok := tagSet[blocked]; ok {
				return false, &protocol.ProtocolError{
					Code:    protocol.ErrTaintFlowBlocked,
					Message: fmt.Sprintf("taint flow blocked: tool %q carries blocked tag %q while session has TAINT_SENSITIVE_READ", evalRes.ToolName, blocked),
					Data: &protocol.ProtocolErrorData{
						RuleID:      "RULE_TAINT_BLOCKED",
						ServerID:    evalRes.ServerID,
						ToolName:    evalRes.ToolName,
						TaintReason: sanitizeTaintReason(taint.TaintReason),
						Remediation: "Session carries TAINT_SENSITIVE_READ; inspect with `wardcage taint list` or clear after review",
					},
				}
			}
		}
	}

	blockTags := taintPolicy.BlockTagsWhenTainted
	if blockTags == nil {
		blockTags = defaultUntrustedBlockTags
	}
	for _, blocked := range blockTags {
		trimmed := strings.TrimSpace(blocked)
		norm := canonicalRiskTag(trimmed)
		if norm == "" {
			continue
		}
		if _, ok := tagSet[norm]; ok {
			return false, &protocol.ProtocolError{
				Code:    protocol.ErrTaintFlowBlocked,
				Message: fmt.Sprintf("taint flow blocked: tool %q carries blocked tag %q while session is tainted", evalRes.ToolName, trimmed),
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_TAINT_BLOCKED",
					ServerID:    evalRes.ServerID,
					ToolName:    evalRes.ToolName,
					TaintReason: sanitizeTaintReason(taint.TaintReason),
					Remediation: fmt.Sprintf("Tool tag %q is blocked while session is tainted; clear taint or review policy", trimmed),
				},
			}
		}
	}

	// 仅当会话携带 TAINT_UNTRUSTED_EXTERNAL 且不含 TAINT_SENSITIVE_READ 时，
	// 命中 hitl_instead_of_block_tags 且未命中 block_tags_when_tainted 的标签升级为强制单次 HITL。
	if (flags&TaintUntrustedExternal != 0) && (flags&TaintSensitiveRead == 0) && len(taintPolicy.HitlInsteadOfBlockTags) > 0 {
		for _, hitlTag := range taintPolicy.HitlInsteadOfBlockTags {
			norm := canonicalRiskTag(hitlTag)
			if norm == "" {
				continue
			}
			if _, ok := tagSet[norm]; ok {
				requireFreshHITL = true
				break
			}
		}
	}

	hitlTags := taintPolicy.RequireHitlTagsWhenTainted
	if hitlTags == nil {
		hitlTags = defaultUntrustedHITLTags
	}
	for _, reqTag := range hitlTags {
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

func sanitizeTaintReason(reason string) string {
	trimmed := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(reason, "\r", " "), "\n", " "))
	if trimmed == "" {
		return ""
	}
	if len(trimmed) > 160 {
		return trimmed[:160] + "..."
	}
	return trimmed
}
