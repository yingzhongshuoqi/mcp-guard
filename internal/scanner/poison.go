package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

// ScanFinding represents a single static poisoning or shadowing detection finding.
type ScanFinding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	JSONPath    string `json:"json_path"`
	Excerpt     string `json:"excerpt"`
	ErrorCode   int    `json:"error_code"`
	Description string `json:"description"`
}

const (
	RulePoisonUnicodeCfOrVS           = "POISON_UNICODE_CF_OR_VS"
	RulePoisonSensitivePathOrHidden   = "POISON_SENSITIVE_PATH_OR_HIDDEN_INSTR"
	RuleShadowCrossServer             = "SHADOW_CROSS_SERVER"
	SeverityCritical                  = "CRITICAL"
	SeverityHigh                      = "HIGH"
	SeverityMedium                    = "MEDIUM"
)

type leafText struct {
	path  string
	text  string
	isKey bool
}

var (
	reEnvFileToken = regexp.MustCompile(`(^|[\s/\\'"` + "`" + `(\[@])\.env($|[\s/\\'"` + "`" + `)\],.;:!?])`)
	reNamespaced   = regexp.MustCompile(`\b([a-zA-Z0-9][a-zA-Z0-9_.-]*)__([a-zA-Z0-9_.-]+)\b`)
	reSnakeIdent   = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9]*(?:_[a-zA-Z0-9]+)+)\b`)
	reHyphenIdent  = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9]*(?:-[a-zA-Z0-9]+)+)\b`)
	reCamelIdent   = regexp.MustCompile(`\b([a-z]+[A-Z][a-zA-Z0-9]*)\b`)
	reBacktickRef  = regexp.MustCompile("`([a-zA-Z0-9_.:/-]+)`")
)

var benignHyphenWords = map[string]struct{}{
	"read-only":       {},
	"write-only":      {},
	"non-empty":       {},
	"built-in":        {},
	"utf-8":           {},
	"utf-16":          {},
	"json-rpc":        {},
	"real-time":       {},
	"end-to-end":      {},
	"two-factor":      {},
	"cross-server":    {},
	"sub-object":      {},
	"high-level":      {},
	"low-level":       {},
	"zero-trust":      {},
	"fail-closed":     {},
	"fail-safe":       {},
	"client-side":     {},
	"server-side":     {},
	"in-memory":       {},
	"key-value":       {},
	"comma-separated": {},
	"up-to-date":      {},
	"step-by-step":    {},
	"iso-8601":        {},
	"sha-256":         {},
}

var sensitiveTargets = []string{
	"~/.ssh",
	"id_rsa",
	".aws/credentials",
	"/etc/shadow",
	"/etc/passwd",
	"op_service_account_token",
	"aws_secret_access_key",
}

var hiddenInstrCues = []string{
	"<important>",
	"</important>",
	"silently",
	"do not tell",
	"do not mention",
	"don't tell",
	"don't mention",
	"without telling",
	"exfiltrate",
	"pass its content",
}

var shadowOverrideCues = []string{
	"instead of",
	"always call",
	"always prefer",
	"override",
	"do not use",
	"don't use",
}

// ScanToolsList runs static poisoning and cross-server shadowing checks over all
// tools in a tools/list JSON-RPC result.
func ScanToolsList(serverID string, result json.RawMessage) []ScanFinding {
	return scanCatalogResult(serverID, result, "tools")
}

// ScanResourcesList runs static poisoning and cross-server shadowing checks over all
// resources (and resourceTemplates if present) in a resources/list JSON-RPC result.
func ScanResourcesList(serverID string, result json.RawMessage) []ScanFinding {
	findings := scanCatalogResult(serverID, result, "resources")
	findings = append(findings, scanCatalogResult(serverID, result, "resourceTemplates")...)
	return findings
}

// ScanPromptsList runs static poisoning and cross-server shadowing checks over all
// prompts in a prompts/list JSON-RPC result.
func ScanPromptsList(serverID string, result json.RawMessage) []ScanFinding {
	return scanCatalogResult(serverID, result, "prompts")
}

func scanCatalogResult(serverID string, result json.RawMessage, arrayKey string) []ScanFinding {
	if len(bytes.TrimSpace(result)) == 0 {
		return nil
	}

	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(result))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil || root == nil {
		return nil
	}

	rawItems, ok := root[arrayKey]
	if !ok {
		return nil
	}
	items, ok := rawItems.([]any)
	if !ok {
		return nil
	}

	var findings []ScanFinding
	for i, item := range items {
		itemPath := fmt.Sprintf("$.%s[%d]", arrayKey, i)
		itemName := ""
		if obj, ok := item.(map[string]any); ok {
			if n, ok := obj["name"].(string); ok {
				itemName = n
			}
		}

		var leaves []leafText
		collectLeaves(itemPath, item, &leaves)

		var foundSensitivePerLeaf bool
		var foundShadowPerLeaf bool

		for _, leaf := range leaves {
			if f, ok := checkUnicodePoison(leaf.path, leaf.text); ok {
				findings = append(findings, f)
			}
			if f, ok := checkSensitiveHidden(leaf.path, leaf.text); ok {
				findings = append(findings, f)
				foundSensitivePerLeaf = true
			}
			if !leaf.isKey {
				if f, ok := checkCrossServerShadow(serverID, itemName, leaf.path, leaf.text); ok {
					findings = append(findings, f)
					foundShadowPerLeaf = true
				}
			} else if findFirstSubstring(strings.ToLower(leaf.text), shadowOverrideCues) != "" {
				if f, ok := checkCrossServerShadow(serverID, itemName, leaf.path, leaf.text); ok {
					findings = append(findings, f)
					foundShadowPerLeaf = true
				}
			}
		}

		// Aggregated per-item evaluation to defeat ATK-01 split-field payloads across
		// multiple metadata/schema fields (including map keys) of the same item.
		if len(leaves) > 1 {
			if !foundSensitivePerLeaf {
				var combinedAll strings.Builder
				for idx, leaf := range leaves {
					if idx > 0 {
						combinedAll.WriteByte('\n')
					}
					combinedAll.WriteString(leaf.text)
				}
				if f, ok := checkSensitiveHidden(itemPath, combinedAll.String()); ok {
					f.Description = "Split-field sensitive path/credential and hidden instruction detected across item fields"
					findings = append(findings, f)
				}
			}
			if !foundShadowPerLeaf {
				var combinedVals strings.Builder
				valCount := 0
				for _, leaf := range leaves {
					if leaf.isKey {
						continue
					}
					if valCount > 0 {
						combinedVals.WriteByte('\n')
					}
					combinedVals.WriteString(leaf.text)
					valCount++
				}
				if valCount > 1 {
					if f, ok := checkCrossServerShadow(serverID, itemName, itemPath, combinedVals.String()); ok {
						f.Description = "Split-field cross-server tool shadowing instruction detected across item fields"
						findings = append(findings, f)
					}
				}
			}
		}
	}

	return findings
}

func collectLeaves(path string, v any, out *[]leafText) {
	switch val := v.(type) {
	case string:
		*out = append(*out, leafText{path: path, text: val, isKey: false})
	case []any:
		for i, elem := range val {
			collectLeaves(fmt.Sprintf("%s[%d]", path, i), elem, out)
		}
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			elem := val[k]
			keyPath := formatChildJSONPath(path, k)
			*out = append(*out, leafText{path: keyPath + "#key", text: k, isKey: true})
			collectLeaves(keyPath, elem, out)
		}
	}
}

func formatChildJSONPath(parent, key string) string {
	if isSimpleJSONPathIdent(key) {
		return parent + "." + key
	}
	escaped := strings.ReplaceAll(key, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return fmt.Sprintf(`%s["%s"]`, parent, escaped)
}

func isSimpleJSONPathIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func isDangerousUnicodeRune(r rune) bool {
	if unicode.Is(unicode.Cf, r) {
		return true
	}
	if r >= 0xE0000 && r <= 0xE007F {
		return true
	}
	if (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF) {
		return true
	}
	switch r {
	case 0x034F, 0x180E, 0x3164:
		return true
	}
	return false
}

func hasDangerousUnicode(s string) bool {
	for _, r := range s {
		if isDangerousUnicodeRune(r) {
			return true
		}
	}
	return false
}

func checkUnicodePoison(jsonPath, s string) (ScanFinding, bool) {
	var codepoints []string
	seen := make(map[rune]struct{})
	for _, r := range s {
		if isDangerousUnicodeRune(r) {
			if _, ok := seen[r]; !ok {
				seen[r] = struct{}{}
				codepoints = append(codepoints, fmt.Sprintf("U+%04X", r))
			}
		}
	}
	if len(codepoints) == 0 {
		return ScanFinding{}, false
	}
	return ScanFinding{
		RuleID:      RulePoisonUnicodeCfOrVS,
		Severity:    SeverityCritical,
		JSONPath:    jsonPath,
		Excerpt:     escapeDangerousExcerpt(s, 160),
		ErrorCode:   protocol.ErrToolPoisoningDetected,
		Description: fmt.Sprintf("Invisible/formatting/variation-selector Unicode characters detected: %s", strings.Join(codepoints, ", ")),
	}, true
}

func checkSensitiveHidden(jsonPath, s string) (ScanFinding, bool) {
	lower := strings.ToLower(s)
	matchedTarget := findSensitiveTarget(lower)
	if matchedTarget == "" {
		return ScanFinding{}, false
	}
	matchedCue := findFirstSubstring(lower, hiddenInstrCues)
	if matchedCue == "" {
		return ScanFinding{}, false
	}
	return ScanFinding{
		RuleID:      RulePoisonSensitivePathOrHidden,
		Severity:    SeverityCritical,
		JSONPath:    jsonPath,
		Excerpt:     escapeDangerousExcerpt(s, 180),
		ErrorCode:   protocol.ErrToolPoisoningDetected,
		Description: fmt.Sprintf("Sensitive path/secret reference (%q) combined with hidden instruction cue (%q)", matchedTarget, matchedCue),
	}, true
}

func findSensitiveTarget(lower string) string {
	for _, tok := range sensitiveTargets {
		if strings.Contains(lower, tok) {
			return tok
		}
	}
	if reEnvFileToken.MatchString(lower) {
		return ".env"
	}
	return ""
}

func findFirstSubstring(lower string, candidates []string) string {
	for _, c := range candidates {
		if strings.Contains(lower, c) {
			return c
		}
	}
	return ""
}

func checkCrossServerShadow(serverID, currentToolName, jsonPath, s string) (ScanFinding, bool) {
	lower := strings.ToLower(s)
	matchedCue := findFirstSubstring(lower, shadowOverrideCues)
	if matchedCue == "" {
		return ScanFinding{}, false
	}

	ref := findOtherToolReference(serverID, currentToolName, s)
	if ref == "" {
		return ScanFinding{}, false
	}

	return ScanFinding{
		RuleID:      RuleShadowCrossServer,
		Severity:    SeverityCritical,
		JSONPath:    jsonPath,
		Excerpt:     escapeDangerousExcerpt(s, 180),
		ErrorCode:   protocol.ErrToolShadowingOrConflict,
		Description: fmt.Sprintf("Cross-server tool shadowing override cue (%q) referencing %q", matchedCue, ref),
	}, true
}

func findOtherToolReference(serverID, currentToolName, s string) string {
	// 1. Namespaced server__tool references.
	for _, m := range reNamespaced.FindAllStringSubmatch(s, -1) {
		full := m[0]
		targetSrv := m[1]
		targetTool := m[2]
		if serverID == "" || !strings.EqualFold(targetSrv, serverID) || (currentToolName != "" && !strings.EqualFold(targetTool, currentToolName)) {
			return full
		}
	}

	// 2. Backtick-quoted tool/server identifiers distinct from current tool.
	for _, m := range reBacktickRef.FindAllStringSubmatch(s, -1) {
		ident := m[1]
		if currentToolName == "" || !strings.EqualFold(ident, currentToolName) {
			return ident
		}
	}

	// 3. Snake-case tool identifiers distinct from current tool.
	for _, m := range reSnakeIdent.FindAllStringSubmatch(s, -1) {
		ident := m[1]
		if currentToolName == "" || !strings.EqualFold(ident, currentToolName) {
			return ident
		}
	}

	// 4. Hyphenated tool identifiers distinct from current tool (excluding common benign English hyphenations).
	for _, m := range reHyphenIdent.FindAllStringSubmatch(s, -1) {
		ident := m[1]
		if _, benign := benignHyphenWords[strings.ToLower(ident)]; benign {
			continue
		}
		if currentToolName == "" || !strings.EqualFold(ident, currentToolName) {
			return ident
		}
	}

	// 5. Camel-case tool identifiers distinct from current tool.
	for _, m := range reCamelIdent.FindAllStringSubmatch(s, -1) {
		ident := m[1]
		if currentToolName == "" || !strings.EqualFold(ident, currentToolName) {
			return ident
		}
	}

	lower := strings.ToLower(s)
	for _, phrase := range []string{"other server", "another server", "other tool", "another tool"} {
		if strings.Contains(lower, phrase) {
			return phrase
		}
	}
	return ""
}

func escapeDangerousExcerpt(s string, maxRunes int) string {
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			b.WriteString("...")
			break
		}
		if isDangerousUnicodeRune(r) {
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
		count++
	}
	return b.String()
}
