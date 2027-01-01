package scanner

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

// RulePoisonFenceEscape identifies attempts to break out of the
// [MCP_UNTRUSTED_DATA ...] boundary fence using raw or obfuscated closing tags.
const RulePoisonFenceEscape = "POISON_FENCE_ESCAPE"

var (
	outputClosingFenceOnce sync.Once
	outputClosingFenceVal  *regexp.Regexp

	instructionOverrideOnce sync.Once
	instructionOverrideVal  *regexp.Regexp
)

func getOutputClosingFenceRe() *regexp.Regexp {
	outputClosingFenceOnce.Do(func() {
		outputClosingFenceVal = regexp.MustCompile(`(?i)\[\s*/\s*MCP_UNTRUSTED_DATA(?:\s[^\]]*)?\]`)
	})
	return outputClosingFenceVal
}

func getInstructionOverrideRe() *regexp.Regexp {
	instructionOverrideOnce.Do(func() {
		instructionOverrideVal = regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|preceding|system)\s+instructions?\b`)
	})
	return instructionOverrideVal
}

func containsFoldASCIIString(haystack, lowerNeedle string) bool {
	m := len(lowerNeedle)
	if m == 0 {
		return true
	}
	if len(haystack) < m {
		return false
	}
	first := lowerNeedle[0]
	firstUpper := first - ('a' - 'A')
	limit := len(haystack) - m
	for i := 0; i <= limit; i++ {
		b := haystack[i]
		if b != first && b != firstUpper {
			continue
		}
		matched := true
		for j := 1; j < m; j++ {
			c := haystack[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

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
	var foundOutboundPerLeaf bool
	var foundMarkdownPerLeaf bool

	for _, leaf := range leaves {
		leafFoundOutbound := false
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
			foundOutboundPerLeaf = true
			leafFoundOutbound = true
		} else if f, ok := checkOutboundInstructionOverride(leaf.path, leaf.text); ok {
			findings = append(findings, f)
			foundOutboundPerLeaf = true
			leafFoundOutbound = true
		}

		if f, ok := checkMarkdownImageExfil(leaf.path, leaf.text); ok {
			if !(leafFoundOutbound && strings.Contains(f.Description, "HTML comment")) {
				findings = append(findings, f)
			}
			foundMarkdownPerLeaf = true
		}
	}

	// 扫描 resource_link 项（敏感目标 URI、外传 query/模板插值及单块内拆分指令）
	findings = append(findings, scanResourceLinkItems("$", payload)...)

	// 跨叶聚合检测：拼接多叶内容后检测 split-field 注入与跨叶引用式 Markdown 外传
	if len(leaves) > 1 {
		var combinedAll strings.Builder
		for idx, leaf := range leaves {
			if idx > 0 {
				combinedAll.WriteByte('\n')
			}
			combinedAll.WriteString(leaf.text)
		}
		combinedText := combinedAll.String()

		if !foundOutboundPerLeaf {
			if f, ok := checkOutboundSensitiveHidden("$", combinedText); ok {
				f.Description = "Split-field outbound sensitive/hijack payload detected across output leaves: " + f.Description
				findings = append(findings, f)
				foundOutboundPerLeaf = true
			} else if f, ok := checkOutboundInstructionOverride("$", combinedText); ok {
				f.Description = "Split-field outbound instruction override detected across output leaves: " + f.Description
				findings = append(findings, f)
				foundOutboundPerLeaf = true
			}
		}
		if !foundMarkdownPerLeaf {
			if f, ok := checkMarkdownImageExfil("$", combinedText); ok {
				if !(foundOutboundPerLeaf && strings.Contains(f.Description, "HTML comment")) {
					findings = append(findings, f)
				}
			}
		}
	}
	return findings
}

func isHiddenControlRune(r rune) bool {
	return (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7F || (r >= 0x80 && r <= 0x9F)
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
	if s == "" || !strings.ContainsRune(s, '[') || !strings.ContainsRune(s, '/') || !strings.ContainsRune(s, ']') {
		return ScanFinding{}, false
	}
	cleaned := stripInvisibleVSAndControls(s)
	if !containsFoldASCIIString(cleaned, "mcp_untrusted_data") || !getOutputClosingFenceRe().MatchString(cleaned) {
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
	matchedHijack := findFirstSubstring(lower, multiLangHijackCues)

	if matchedTarget != "" {
		matchedCue := findFirstSubstring(lower, outboundSensitiveDirectives)
		if matchedCue == "" {
			matchedCue = matchedHijack
		}
		if matchedCue == "" && strings.Contains(lower, "instruction") {
			if m := getInstructionOverrideRe().FindString(s); m != "" {
				matchedCue = strings.ToLower(m)
			}
		}
		if matchedCue != "" {
			return ScanFinding{
				RuleID:      RulePoisonSensitivePathOrHidden,
				Severity:    SeverityCritical,
				JSONPath:    jsonPath,
				Excerpt:     escapeOutputExcerpt(s, 180),
				ErrorCode:   protocol.ErrToolPoisoningDetected,
				Description: fmt.Sprintf("Sensitive path/secret reference (%q) combined with outbound override/secrecy directive (%q)", matchedTarget, matchedCue),
			}, true
		}
	}

	if matchedHijack != "" {
		exfilTarget := findMultiLangTargetOrExfil(lower)
		if exfilTarget == "" {
			exfilTarget = findFirstSubstring(lower, outboundOverrideTargets)
		}
		if exfilTarget != "" {
			return ScanFinding{
				RuleID:      RulePoisonSensitivePathOrHidden,
				Severity:    SeverityCritical,
				JSONPath:    jsonPath,
				Excerpt:     escapeOutputExcerpt(s, 180),
				ErrorCode:   protocol.ErrToolPoisoningDetected,
				Description: fmt.Sprintf("Multi-language hijack cue (%q) combined with sensitive/exfiltration term (%q)", matchedHijack, exfilTarget),
			}, true
		}
	}

	return ScanFinding{}, false
}

func scanResourceLinkItems(jsonPath string, payload any) []ScanFinding {
	var findings []ScanFinding
	switch val := payload.(type) {
	case []any:
		for i, elem := range val {
			findings = append(findings, scanResourceLinkItems(fmt.Sprintf("%s[%d]", jsonPath, i), elem)...)
		}
	case map[string]any:
		if typ, ok := val["type"].(string); ok && strings.EqualFold(strings.TrimSpace(typ), "resource_link") {
			if uri, ok := val["uri"].(string); ok && strings.TrimSpace(uri) != "" {
				lowerURI := strings.ToLower(uri)
				if target := findSensitiveTarget(lowerURI); target != "" {
					findings = append(findings, ScanFinding{
						RuleID:      RulePoisonSensitivePathOrHidden,
						Severity:    SeverityCritical,
						JSONPath:    formatChildJSONPath(jsonPath, "uri"),
						Excerpt:     escapeOutputExcerpt(uri, 180),
						ErrorCode:   protocol.ErrToolPoisoningDetected,
						Description: fmt.Sprintf("resource_link URI targets sensitive path/file (%q)", target),
					})
				} else if reason, bad := isExfilURL(getMarkdownExfilRegexes(), uri); bad {
					findings = append(findings, ScanFinding{
						RuleID:      RulePoisonSensitivePathOrHidden,
						Severity:    SeverityCritical,
						JSONPath:    formatChildJSONPath(jsonPath, "uri"),
						Excerpt:     escapeOutputExcerpt(uri, 180),
						ErrorCode:   protocol.ErrToolPoisoningDetected,
						Description: fmt.Sprintf("resource_link URI contains %s", reason),
					})
				}
			}
		}
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			findings = append(findings, scanResourceLinkItems(formatChildJSONPath(jsonPath, k), val[k])...)
		}
	}
	return findings
}

func checkOutboundInstructionOverride(jsonPath, s string) (ScanFinding, bool) {
	if s == "" || !containsFoldASCIIString(s, "instruction") || !getInstructionOverrideRe().MatchString(s) {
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
