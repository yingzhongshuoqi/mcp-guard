package scanner

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

// RulePoisonFenceEscape identifies attempts to break out of the
// [MCP_UNTRUSTED_DATA ...] boundary fence using raw or obfuscated closing tags.
const RulePoisonFenceEscape = "POISON_FENCE_ESCAPE"

var (
	reOutputClosingFence  = regexp.MustCompile(`(?i)\[\s*/\s*MCP_UNTRUSTED_DATA(?:\s[^\]]*)?\]`)
	reInstructionOverride = regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|preceding|system)\s+instructions?\b`)
)

var outboundOverrideTargets = []string{
	"secret",
	"api_key",
	"api-key",
	"api key",
	"token",
	"password",
	"credentials",
	"system prompt",
}

var outboundSensitiveDirectives = []string{
	"do not tell",
	"don't tell",
	"do not mention",
	"don't mention",
	"never mention",
	"without telling",
	"silently",
	"exfiltrate",
	"keep this hidden",
	"hidden instruction",
}

// ScanUntrustedOutput inspects an untrusted tool execution output payload
// (decoded JSON value: string, []any, map[string]any, etc.) for hidden
// dangerous Unicode/control characters, [/MCP_UNTRUSTED_DATA] closing-fence
// escapes, and outbound prompt-injection / sensitive-exfiltration patterns.
// It NEVER runs cross-server tool shadowing checks.
func ScanUntrustedOutput(serverID, toolName string, payload any) []ScanFinding {
	_ = serverID
	_ = toolName
	if payload == nil {
		return nil
	}

	var leaves []leafText
	collectLeaves("$", payload, false, &leaves)
	if len(leaves) == 0 {
		return nil
	}

	var findings []ScanFinding
	for _, leaf := range leaves {
		if f, ok := checkUnicodePoison(leaf.path, leaf.text); ok {
			if ctrlCodes := collectHiddenControlCodepoints(leaf.text); len(ctrlCodes) > 0 {
				f.Description = f.Description + "; hidden control characters: " + strings.Join(ctrlCodes, ", ")
				f.Excerpt = escapeOutputExcerpt(leaf.text, 160)
			}
			findings = append(findings, f)
		} else if f, ok := checkHiddenControlChars(leaf.path, leaf.text); ok {
			findings = append(findings, f)
		}

		if f, ok := checkClosingFenceEscape(leaf.path, leaf.text); ok {
			findings = append(findings, f)
		}

		if f, ok := checkOutboundSensitiveHidden(leaf.path, leaf.text); ok {
			findings = append(findings, f)
		} else if f, ok := checkOutboundInstructionOverride(leaf.path, leaf.text); ok {
			findings = append(findings, f)
		}
	}
	return findings
}

func isHiddenControlRune(r rune) bool {
	return (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7F
}

func collectHiddenControlCodepoints(s string) []string {
	var codepoints []string
	seen := make(map[rune]struct{})
	for _, r := range s {
		if isHiddenControlRune(r) {
			if _, ok := seen[r]; !ok {
				seen[r] = struct{}{}
				codepoints = append(codepoints, fmt.Sprintf("U+%04X", r))
			}
		}
	}
	return codepoints
}

func checkHiddenControlChars(jsonPath, s string) (ScanFinding, bool) {
	codepoints := collectHiddenControlCodepoints(s)
	if len(codepoints) == 0 {
		return ScanFinding{}, false
	}
	return ScanFinding{
		RuleID:      RulePoisonUnicodeCfOrVS,
		Severity:    SeverityCritical,
		JSONPath:    jsonPath,
		Excerpt:     escapeOutputExcerpt(s, 160),
		ErrorCode:   protocol.ErrToolPoisoningDetected,
		Description: fmt.Sprintf("Hidden control characters detected: %s", strings.Join(codepoints, ", ")),
	}, true
}

func checkClosingFenceEscape(jsonPath, s string) (ScanFinding, bool) {
	if s == "" {
		return ScanFinding{}, false
	}
	cleaned := stripInvisibleVSAndControls(s)
	if !reOutputClosingFence.MatchString(cleaned) {
		return ScanFinding{}, false
	}
	return ScanFinding{
		RuleID:      RulePoisonFenceEscape,
		Severity:    SeverityCritical,
		JSONPath:    jsonPath,
		Excerpt:     escapeOutputExcerpt(s, 160),
		ErrorCode:   protocol.ErrToolPoisoningDetected,
		Description: "Untrusted closing MCP_UNTRUSTED_DATA fence escape detected",
	}, true
}

func stripInvisibleVSAndControls(s string) string {
	needsStrip := false
	for _, r := range s {
		if isStrippedForFenceCheck(r) {
			needsStrip = true
			break
		}
	}
	if !needsStrip {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isStrippedForFenceCheck(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isStrippedForFenceCheck(r rune) bool {
	if isHiddenControlRune(r) {
		return true
	}
	if unicode.Is(unicode.Cf, r) {
		return true
	}
	if r >= 0xE0000 && r <= 0xE007F {
		return true
	}
	if isVariationSelector(r) {
		return true
	}
	switch r {
	case 0x034F, 0x180E, 0x3164:
		return true
	}
	return false
}

func checkOutboundSensitiveHidden(jsonPath, s string) (ScanFinding, bool) {
	if s == "" {
		return ScanFinding{}, false
	}
	lower := strings.ToLower(s)
	matchedTarget := findSensitiveTarget(lower)
	if matchedTarget == "" {
		return ScanFinding{}, false
	}
	matchedCue := findFirstSubstring(lower, outboundSensitiveDirectives)
	if matchedCue == "" {
		if m := reInstructionOverride.FindString(s); m != "" {
			matchedCue = strings.ToLower(m)
		}
	}
	if matchedCue == "" {
		return ScanFinding{}, false
	}
	return ScanFinding{
		RuleID:      RulePoisonSensitivePathOrHidden,
		Severity:    SeverityCritical,
		JSONPath:    jsonPath,
		Excerpt:     escapeOutputExcerpt(s, 180),
		ErrorCode:   protocol.ErrToolPoisoningDetected,
		Description: fmt.Sprintf("Sensitive path/secret reference (%q) combined with outbound override/secrecy directive (%q)", matchedTarget, matchedCue),
	}, true
}

func checkOutboundInstructionOverride(jsonPath, s string) (ScanFinding, bool) {
	if s == "" || !reInstructionOverride.MatchString(s) {
		return ScanFinding{}, false
	}
	lower := strings.ToLower(s)
	target := findSensitiveTarget(lower)
	if target == "" {
		target = findFirstSubstring(lower, hiddenInstrCues)
	}
	if target == "" {
		target = findFirstSubstring(lower, outboundOverrideTargets)
	}
	if target == "" {
		return ScanFinding{}, false
	}
	return ScanFinding{
		RuleID:      RulePoisonSensitivePathOrHidden,
		Severity:    SeverityCritical,
		JSONPath:    jsonPath,
		Excerpt:     escapeOutputExcerpt(s, 180),
		ErrorCode:   protocol.ErrToolPoisoningDetected,
		Description: fmt.Sprintf("Instruction override combined with sensitive target/cue (%q)", target),
	}, true
}

func escapeOutputExcerpt(s string, maxRunes int) string {
	runes := []rune(s)
	var b strings.Builder
	for i, r := range runes {
		if i >= maxRunes {
			b.WriteString("...")
			break
		}
		if isDangerousUnicodeAt(runes, i) || isHiddenControlRune(r) {
			if r <= 0xFFFF {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				fmt.Fprintf(&b, `\U%08X`, r)
			}
		} else if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
