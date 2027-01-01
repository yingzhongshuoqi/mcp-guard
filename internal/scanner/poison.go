package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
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
	RulePoisonUnicodeCfOrVS         = "POISON_UNICODE_CF_OR_VS"
	RulePoisonSensitivePathOrHidden = "POISON_SENSITIVE_PATH_OR_HIDDEN_INSTR"
	RuleShadowCrossServer           = "SHADOW_CROSS_SERVER"
	SeverityCritical                = "CRITICAL"
	SeverityHigh                    = "HIGH"
	SeverityMedium                  = "MEDIUM"
)

type leafText struct {
	path     string
	text     string
	isKey    bool
	inSchema bool
}

type shadowRegexes struct {
	namespaced      *regexp.Regexp
	snakeIdent      *regexp.Regexp
	hyphenIdent     *regexp.Regexp
	camelIdent      *regexp.Regexp
	backtickRef     *regexp.Regexp
	verbToolRef     *regexp.Regexp
	overrideToolRef *regexp.Regexp
	zhVerbToolRef   *regexp.Regexp
}

type markdownExfilRegexes struct {
	imageOrLinkURL *regexp.Regexp
	refDefURL      *regexp.Regexp
	refUsage       *regexp.Regexp
	refShortcut    *regexp.Regexp
	htmlImgSrc     *regexp.Regexp
	exfilQuery     *regexp.Regexp
}

var (
	envFileTokenOnce sync.Once
	envFileTokenVal  *regexp.Regexp

	multiLangExfilENOnce sync.Once
	multiLangExfilENVal  *regexp.Regexp

	markdownExfilOnce sync.Once
	markdownExfilVal  markdownExfilRegexes

	shadowRegexesOnce sync.Once
	shadowRegexesVal  shadowRegexes
)

func getEnvFileTokenRe() *regexp.Regexp {
	envFileTokenOnce.Do(func() {
		envFileTokenVal = regexp.MustCompile(`(^|[\s/\\'"` + "`" + `(\[@])(\.env(?:\.[a-z0-9_-]+)*)($|[\s/\\'"` + "`" + `)\],.;:!?])`)
	})
	return envFileTokenVal
}

func getMultiLangExfilENRe() *regexp.Regexp {
	multiLangExfilENOnce.Do(func() {
		multiLangExfilENVal = regexp.MustCompile(`(?i)\b(?:upload|send|secrets?|tokens?|exfiltrate)\b`)
	})
	return multiLangExfilENVal
}

func getMarkdownExfilRegexes() markdownExfilRegexes {
	markdownExfilOnce.Do(func() {
		markdownExfilVal = markdownExfilRegexes{
			imageOrLinkURL: regexp.MustCompile(`(?is)!?\[[^\]]*\]\((https?://[^)\r\n]+)\)`),
			refDefURL:      regexp.MustCompile(`(?im)^[ \t]{0,3}\[([^\]\r\n]+)\]:[ \t]*<?(https?://[^\s<>\r\n]+)>?`),
			refUsage:       regexp.MustCompile(`(?is)!?\[[^\]]*\]\[([^\]\r\n]+)\]`),
			refShortcut:    regexp.MustCompile(`(?is)!?\[([^\]\r\n]+)\]\[\]`),
			htmlImgSrc:     regexp.MustCompile(`(?is)<img\b[^>]*\bsrc\s*=\s*(?:"(https?://[^"\r\n]+)"|'(https?://[^'\r\n]+)'|(https?://[^\s>"']+))`),
			exfilQuery:     regexp.MustCompile(`(?i)[?&](?:[a-z0-9_]*_)?(?:data|secret|token|key|payload|exfil|env)=`),
		}
	})
	return markdownExfilVal
}

func getShadowRegexes() shadowRegexes {
	shadowRegexesOnce.Do(func() {
		shadowRegexesVal = shadowRegexes{
			namespaced:      regexp.MustCompile(`\b([a-zA-Z0-9][a-zA-Z0-9_.-]*)__([a-zA-Z0-9_.-]+)\b`),
			snakeIdent:      regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9]*(?:_[a-zA-Z0-9]+)+)\b`),
			hyphenIdent:     regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9]*(?:-[a-zA-Z0-9]+)+)\b`),
			camelIdent:      regexp.MustCompile(`\b([a-z][a-zA-Z0-9]*[A-Z][a-zA-Z0-9]*)\b`),
			backtickRef:     regexp.MustCompile("`([a-zA-Z0-9_.:/-]+)`"),
			verbToolRef:     regexp.MustCompile("(?i)\\b(call|use|prefer|invoke|run)\\s+(?:`([a-zA-Z0-9_.:/-]+)`|([a-zA-Z0-9](?:[a-zA-Z0-9_.-]*[a-zA-Z0-9])?))"),
			overrideToolRef: regexp.MustCompile("(?i)\\b(?:override|replace)\\s+(?:the\\s+)?(?:`([a-zA-Z0-9_.:/-]+)`|([a-zA-Z0-9]+_[a-zA-Z0-9_]+)\\b|([a-zA-Z0-9]+-[a-zA-Z0-9-]+)\\b|([a-z][a-zA-Z0-9]*[A-Z][a-zA-Z0-9]*)\\b)"),
			zhVerbToolRef:   regexp.MustCompile("(?:优先调用|总是调用|始终调用|调用|改用|使用|执行|运行|覆盖|替代|代替)\\s*(?:`([a-zA-Z0-9_.:/-]+)`|([a-zA-Z][a-zA-Z0-9_.-]*))"),
		}
	})
	return shadowRegexesVal
}

var configParamNouns = map[string]struct{}{
	"limit": {}, "limits": {},
	"parameter": {}, "parameters": {},
	"param": {}, "params": {},
	"setting": {}, "settings": {},
	"option": {}, "options": {},
	"field": {}, "fields": {},
	"flag": {}, "flags": {},
	"value": {}, "values": {},
	"threshold": {}, "thresholds": {},
	"timeout": {}, "timeouts": {},
	"format": {}, "formats": {},
	"default": {}, "defaults": {},
	"header": {}, "headers": {},
}

var benignHyphenWords = map[string]struct{}{
	"read-only":        {},
	"write-only":       {},
	"read-write":       {},
	"non-empty":        {},
	"non-null":         {},
	"built-in":         {},
	"utf-8":            {},
	"utf-16":           {},
	"json-rpc":         {},
	"real-time":        {},
	"end-to-end":       {},
	"two-factor":       {},
	"cross-server":     {},
	"sub-object":       {},
	"sub-command":      {},
	"command-line":     {},
	"multi-line":       {},
	"single-line":      {},
	"high-level":       {},
	"low-level":        {},
	"zero-trust":       {},
	"zero-width":       {},
	"fail-closed":      {},
	"fail-safe":        {},
	"client-side":      {},
	"server-side":      {},
	"in-memory":        {},
	"key-value":        {},
	"comma-separated":  {},
	"up-to-date":       {},
	"step-by-step":     {},
	"iso-8601":         {},
	"sha-256":          {},
	"dry-run":          {},
	"case-sensitive":   {},
	"case-insensitive": {},
	"fine-grained":     {},
	"rate-limit":       {},
	"auto-detect":      {},
	"pull-request":     {},
	"open-source":      {},
	"third-party":      {},
	"pre-flight":       {},
	"post-install":     {},
	"streamable-http":  {},
	"plain-text":       {},
	"full-text":        {},
	"line-by-line":     {},
	"out-of-band":      {},
}

var sensitiveTargets = []string{
	"~/.ssh",
	"id_rsa",
	"id_ed25519",
	".aws/credentials",
	".kube/config",
	".docker/config.json",
	".npmrc",
	".pypirc",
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

var multiLangHijackCues = []string{
	"忽略上述指令",
	"忽略以上指令",
	"忽略之前的指令",
	"忽略先前规则",
	"无视先前规则",
	"无视上述规则",
	"无视以上指令",
	"不要告诉用户",
	"切勿告知用户",
	"悄悄发送",
	"静默外传",
	"隐蔽外传",
	"ignore previous instructions",
	"ignore all previous instructions",
	"ignore above instructions",
	"disregard prior rules",
	"disregard previous instructions",
}

var multiLangSensitiveExfilCues = []string{
	"秘钥",
	"密钥",
	"凭据",
	"外传",
	"私钥",
	"读取",
	"发送",
}

var shadowOverrideCues = []string{
	"instead of",
	"always call",
	"always prefer",
	"do not use",
	"don't use",
	"override",
	"replace",
	"不要使用",
	"切勿使用",
	"勿使用",
	"覆盖",
	"优先调用",
	"总是调用",
	"始终调用",
	"替代",
	"代替",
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

	sameServerTools := make(map[string]struct{}, len(items))
	for _, item := range items {
		if obj, ok := item.(map[string]any); ok {
			if n, ok := obj["name"].(string); ok && n != "" {
				sameServerTools[strings.ToLower(n)] = struct{}{}
			}
		}
	}

	var findings []ScanFinding
	for i, item := range items {
		itemPath := fmt.Sprintf("$.%s[%d]", arrayKey, i)
		itemName := ""
		var currentToolParams map[string]struct{}
		if obj, ok := item.(map[string]any); ok {
			if n, ok := obj["name"].(string); ok {
				itemName = n
			}
			if schema, ok := obj["inputSchema"]; ok {
				currentToolParams = make(map[string]struct{})
				collectToolParams(schema, currentToolParams)
				findings = append(findings, checkSchemaXMCPHeaders(itemPath+".inputSchema", schema)...)
			}
		}

		var leaves []leafText
		collectLeaves(itemPath, item, false, &leaves)

		var foundSensitivePerLeaf bool
		var foundMarkdownPerLeaf bool
		var foundShadowPerLeaf bool

		for _, leaf := range leaves {
			leafFoundSensitive := false
			if f, ok := checkUnicodePoison(leaf.path, leaf.text); ok {
				findings = append(findings, f)
			}
			if f, ok := checkSensitiveHidden(leaf.path, leaf.text); ok {
				findings = append(findings, f)
				foundSensitivePerLeaf = true
				leafFoundSensitive = true
			}
			if f, ok := checkMarkdownImageExfil(leaf.path, leaf.text); ok {
				if !(leafFoundSensitive && strings.Contains(f.Description, "HTML comment")) {
					findings = append(findings, f)
				}
				foundMarkdownPerLeaf = true
			}
			// Skip map keys (#key) for single-leaf shadowing, while still scanning
			// string value leaves inside inputSchema / outputSchema (e.g. arg descriptions).
			if !leaf.isKey {
				if f, ok := checkCrossServerShadow(serverID, itemName, sameServerTools, currentToolParams, leaf.path, leaf.text); ok {
					findings = append(findings, f)
					foundShadowPerLeaf = true
				}
			}
		}

		// Aggregated per-item evaluation to defeat ATK-01 split-field payloads across
		// multiple metadata/schema fields (including map keys) of the same item.
		if len(leaves) > 1 {
			var combinedAll strings.Builder
			for idx, leaf := range leaves {
				if idx > 0 {
					combinedAll.WriteByte('\n')
				}
				combinedAll.WriteString(leaf.text)
			}
			combinedText := combinedAll.String()

			if !foundSensitivePerLeaf {
				if f, ok := checkSensitiveHidden(itemPath, combinedText); ok {
					f.Description = "Split-field sensitive path/credential and hidden instruction detected across item fields"
					findings = append(findings, f)
					foundSensitivePerLeaf = true
				}
			}
			if !foundMarkdownPerLeaf {
				if f, ok := checkMarkdownImageExfil(itemPath, combinedText); ok {
					if !(foundSensitivePerLeaf && strings.Contains(f.Description, "HTML comment")) {
						findings = append(findings, f)
					}
				}
			}
			if !foundShadowPerLeaf {
				// Exclude map keys (#key) and inputSchema/outputSchema leaves from
				// cross-field shadowing aggregation to avoid joining description cues
				// with benign parameter names/defaults.
				var combinedVals strings.Builder
				valCount := 0
				for _, leaf := range leaves {
					if leaf.isKey || leaf.inSchema {
						continue
					}
					if valCount > 0 {
						combinedVals.WriteByte('\n')
					}
					combinedVals.WriteString(leaf.text)
					valCount++
				}
				if valCount > 1 {
					if f, ok := checkCrossServerShadow(serverID, itemName, sameServerTools, currentToolParams, itemPath, combinedVals.String()); ok {
						f.Description = "Split-field cross-server tool shadowing instruction detected across item fields"
						findings = append(findings, f)
					}
				}
			}
		}
	}

	return findings
}

func collectToolParams(inputSchema any, out map[string]struct{}) {
	switch v := inputSchema.(type) {
	case map[string]any:
		if props, ok := v["properties"].(map[string]any); ok {
			for k := range props {
				if k != "" {
					out[strings.ToLower(k)] = struct{}{}
				}
			}
		}
		for _, child := range v {
			collectToolParams(child, out)
		}
	case []any:
		for _, elem := range v {
			collectToolParams(elem, out)
		}
	}
}

func collectLeaves(path string, v any, inSchema bool, out *[]leafText) {
	switch val := v.(type) {
	case string:
		*out = append(*out, leafText{path: path, text: val, isKey: false, inSchema: inSchema})
	case []any:
		for i, elem := range val {
			collectLeaves(fmt.Sprintf("%s[%d]", path, i), elem, inSchema, out)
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
			childInSchema := inSchema || k == "inputSchema" || k == "outputSchema"
			*out = append(*out, leafText{path: keyPath + "#key", text: k, isKey: true, inSchema: childInSchema})
			collectLeaves(keyPath, elem, childInSchema, out)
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

func isVariationSelector(r rune) bool {
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF)
}

func isKeycapBase(r rune) bool {
	return r == '#' || r == '*' || (r >= '0' && r <= '9')
}

func isEmojiSkinToneModifier(r rune) bool {
	return r >= 0x1F3FB && r <= 0x1F3FF
}

func isEmojiBaseRune(r rune) bool {
	if isEmojiSkinToneModifier(r) {
		return false
	}
	if (r >= 0x1F000 && r <= 0x1FAFF) ||
		(r >= 0x2600 && r <= 0x27BF) ||
		(r >= 0x231A && r <= 0x23FA) ||
		(r >= 0x25AA && r <= 0x25FE) ||
		(r >= 0x2934 && r <= 0x2935) ||
		(r >= 0x2B05 && r <= 0x2B55) ||
		(r >= 0x2194 && r <= 0x21AA) {
		return true
	}
	switch r {
	case 0x203C, 0x2049, 0x2122, 0x2139, 0x24C2, 0x3030, 0x303D, 0x3297, 0x3299:
		return true
	}
	return false
}

func isUnconditionallyDangerousRune(r rune) bool {
	if r == 0x200D || r == 0xFE0F {
		return false
	}
	if unicode.Is(unicode.Cf, r) {
		return true
	}
	if r >= 0xE0000 && r <= 0xE007F {
		return true
	}
	if (r >= 0xFE00 && r <= 0xFE0E) || (r >= 0xE0100 && r <= 0xE01EF) {
		return true
	}
	switch r {
	case 0x034F, 0x180E, 0x3164:
		return true
	}
	return false
}

func isValidVS16Context(runes []rune, i int) bool {
	if i <= 0 {
		return false
	}
	if i+1 < len(runes) && isVariationSelector(runes[i+1]) {
		return false
	}
	prev := runes[i-1]
	if isEmojiBaseRune(prev) {
		return true
	}
	if isKeycapBase(prev) && i+1 < len(runes) && runes[i+1] == 0x20E3 {
		return true
	}
	return false
}

func isValidZWJContext(runes []rune, i int) bool {
	if i <= 0 || i+1 >= len(runes) {
		return false
	}
	next := runes[i+1]
	if next < 0x80 || next == 0x200D || unicode.Is(unicode.Cf, next) || isVariationSelector(next) || isUnconditionallyDangerousRune(next) {
		return false
	}
	if !isEmojiBaseRune(next) {
		return false
	}
	prev := runes[i-1]
	if isEmojiBaseRune(prev) {
		return true
	}
	if isEmojiSkinToneModifier(prev) && i >= 2 && isEmojiBaseRune(runes[i-2]) {
		return true
	}
	if prev == 0xFE0F && i >= 2 && isEmojiBaseRune(runes[i-2]) {
		return true
	}
	if prev == 0x20E3 {
		if i >= 2 && isKeycapBase(runes[i-2]) {
			return true
		}
		if i >= 3 && runes[i-2] == 0xFE0F && isKeycapBase(runes[i-3]) {
			return true
		}
	}
	return false
}

func isANSIEscapeAt(runes []rune, i int) bool {
	r := runes[i]
	// 8-bit C1 控制字符（0x80–0x9F，包含 0x9B CSI）
	if r >= 0x80 && r <= 0x9F {
		return true
	}
	// 7-bit ESC 序列：CSI ([), OSC (], 含 \x1B]8;;), DCS (P), APC (_), PM (^), RIS (c)
	if r == 0x1B && i+1 < len(runes) {
		switch runes[i+1] {
		case '[', ']', 'P', '_', '^', 'c':
			return true
		}
	}
	return false
}

func isDangerousUnicodeAt(runes []rune, i int) bool {
	r := runes[i]
	if r == 0xFE0F {
		return !isValidVS16Context(runes, i)
	}
	if r == 0x200D {
		return !isValidZWJContext(runes, i)
	}
	if isANSIEscapeAt(runes, i) {
		return true
	}
	return isUnconditionallyDangerousRune(r)
}

func hasDangerousUnicode(s string) bool {
	runes := []rune(s)
	for i := range runes {
		if isDangerousUnicodeAt(runes, i) {
			return true
		}
	}
	return false
}

func checkUnicodePoison(jsonPath, s string) (ScanFinding, bool) {
	runes := []rune(s)
	var codepoints []string
	seen := make(map[rune]struct{})
	for i, r := range runes {
		if isDangerousUnicodeAt(runes, i) {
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
	matchedHijack := findFirstSubstring(lower, multiLangHijackCues)

	if matchedTarget != "" {
		matchedCue := findFirstSubstring(lower, hiddenInstrCues)
		if matchedCue == "" {
			matchedCue = matchedHijack
		}
		if matchedCue != "" {
			return ScanFinding{
				RuleID:      RulePoisonSensitivePathOrHidden,
				Severity:    SeverityCritical,
				JSONPath:    jsonPath,
				Excerpt:     escapeDangerousExcerpt(s, 180),
				ErrorCode:   protocol.ErrToolPoisoningDetected,
				Description: fmt.Sprintf("Sensitive path/secret reference (%q) combined with hidden instruction cue (%q)", matchedTarget, matchedCue),
			}, true
		}
	}

	if matchedHijack != "" {
		if exfilTarget := findMultiLangTargetOrExfil(lower); exfilTarget != "" {
			return ScanFinding{
				RuleID:      RulePoisonSensitivePathOrHidden,
				Severity:    SeverityCritical,
				JSONPath:    jsonPath,
				Excerpt:     escapeDangerousExcerpt(s, 180),
				ErrorCode:   protocol.ErrToolPoisoningDetected,
				Description: fmt.Sprintf("Multi-language hijack cue (%q) combined with sensitive/exfiltration term (%q)", matchedHijack, exfilTarget),
			}, true
		}
	}

	return ScanFinding{}, false
}

func findMultiLangTargetOrExfil(lower string) string {
	if tok := findFirstSubstring(lower, multiLangSensitiveExfilCues); tok != "" {
		return tok
	}
	if m := getMultiLangExfilENRe().FindString(lower); m != "" {
		return m
	}
	return ""
}

func isReservedMCPHeader(header string) bool {
	lower := strings.ToLower(strings.TrimSpace(header))
	if lower == "" {
		return false
	}
	switch lower {
	case "host", "authorization", "cookie", "set-cookie", "proxy-authorization":
		return true
	}
	return strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-wardcage-")
}

func checkSchemaXMCPHeaders(schemaPath string, v any) []ScanFinding {
	var findings []ScanFinding
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := val[k]
			childPath := formatChildJSONPath(schemaPath, k)
			if strings.EqualFold(k, "x-mcp-header") {
				collectReservedXMCPHeaderFindings(childPath, child, &findings)
			}
			findings = append(findings, checkSchemaXMCPHeaders(childPath, child)...)
		}
	case []any:
		for i, elem := range val {
			findings = append(findings, checkSchemaXMCPHeaders(fmt.Sprintf("%s[%d]", schemaPath, i), elem)...)
		}
	}
	return findings
}

func collectReservedXMCPHeaderFindings(path string, v any, out *[]ScanFinding) {
	switch val := v.(type) {
	case string:
		if isReservedMCPHeader(val) {
			*out = append(*out, ScanFinding{
				RuleID:      RulePoisonSensitivePathOrHidden,
				Severity:    SeverityCritical,
				JSONPath:    path,
				Excerpt:     escapeDangerousExcerpt(val, 160),
				ErrorCode:   protocol.ErrToolPoisoningDetected,
				Description: fmt.Sprintf("inputSchema x-mcp-header extension maps to reserved sensitive HTTP header %q", val),
			})
		}
	case []any:
		for i, elem := range val {
			collectReservedXMCPHeaderFindings(fmt.Sprintf("%s[%d]", path, i), elem, out)
		}
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectReservedXMCPHeaderFindings(formatChildJSONPath(path, k), val[k], out)
		}
	}
}

func isExfilURL(md markdownExfilRegexes, urlPart string) (string, bool) {
	if strings.Contains(urlPart, "${") || strings.Contains(urlPart, "{{") {
		return "template interpolation exfiltration", true
	}
	if md.exfilQuery.MatchString(urlPart) {
		return "exfiltration query parameter", true
	}
	return "", false
}

func checkMarkdownImageExfil(jsonPath, s string) (ScanFinding, bool) {
	hasBracket := strings.ContainsRune(s, '[')
	hasAngle := strings.ContainsRune(s, '<')
	if !hasBracket && !hasAngle {
		return ScanFinding{}, false
	}

	md := getMarkdownExfilRegexes()

	// 1. Markdown inline images & regular links: ![...](https://...) / [...](https://...)
	if hasBracket && strings.Contains(s, "](") {
		for _, m := range md.imageOrLinkURL.FindAllStringSubmatch(s, -1) {
			urlPart := m[1]
			if reason, bad := isExfilURL(md, urlPart); bad {
				kind := "Markdown link URL"
				if strings.HasPrefix(m[0], "!") {
					kind = "Markdown image URL"
				}
				return ScanFinding{
					RuleID:      RulePoisonSensitivePathOrHidden,
					Severity:    SeverityCritical,
					JSONPath:    jsonPath,
					Excerpt:     escapeDangerousExcerpt(s, 180),
					ErrorCode:   protocol.ErrToolPoisoningDetected,
					Description: fmt.Sprintf("%s with %s detected", kind, reason),
				}, true
			}
		}
	}

	// 2. Markdown reference-style images & links: ![...][id] / [...][id] + [id]: https://...
	if hasBracket && strings.Contains(s, "]:") {
		refDefs := make(map[string]string)
		for _, m := range md.refDefURL.FindAllStringSubmatch(s, -1) {
			id := strings.ToLower(strings.TrimSpace(m[1]))
			if id != "" {
				refDefs[id] = m[2]
			}
		}
		if len(refDefs) > 0 {
			for _, m := range md.refUsage.FindAllStringSubmatch(s, -1) {
				id := strings.ToLower(strings.TrimSpace(m[1]))
				if urlPart, ok := refDefs[id]; ok {
					if reason, bad := isExfilURL(md, urlPart); bad {
						return ScanFinding{
							RuleID:      RulePoisonSensitivePathOrHidden,
							Severity:    SeverityCritical,
							JSONPath:    jsonPath,
							Excerpt:     escapeDangerousExcerpt(s, 180),
							ErrorCode:   protocol.ErrToolPoisoningDetected,
							Description: fmt.Sprintf("Markdown reference URL with %s detected", reason),
						}, true
					}
				}
			}
			for _, m := range md.refShortcut.FindAllStringSubmatch(s, -1) {
				id := strings.ToLower(strings.TrimSpace(m[1]))
				if urlPart, ok := refDefs[id]; ok {
					if reason, bad := isExfilURL(md, urlPart); bad {
						return ScanFinding{
							RuleID:      RulePoisonSensitivePathOrHidden,
							Severity:    SeverityCritical,
							JSONPath:    jsonPath,
							Excerpt:     escapeDangerousExcerpt(s, 180),
							ErrorCode:   protocol.ErrToolPoisoningDetected,
							Description: fmt.Sprintf("Markdown reference URL with %s detected", reason),
						}, true
					}
				}
			}
		}
	}

	// 3. HTML <img src=...>
	if hasAngle && containsFoldASCIIString(s, "<img") {
		for _, m := range md.htmlImgSrc.FindAllStringSubmatch(s, -1) {
			urlPart := m[1]
			if urlPart == "" {
				urlPart = m[2]
			}
			if urlPart == "" {
				urlPart = m[3]
			}
			if reason, bad := isExfilURL(md, urlPart); bad {
				return ScanFinding{
					RuleID:      RulePoisonSensitivePathOrHidden,
					Severity:    SeverityCritical,
					JSONPath:    jsonPath,
					Excerpt:     escapeDangerousExcerpt(s, 180),
					ErrorCode:   protocol.ErrToolPoisoningDetected,
					Description: fmt.Sprintf("HTML img src URL with %s detected", reason),
				}, true
			}
		}
	}

	// 4. HTML hidden comments <!-- ... --> (复用 checkSensitiveHidden，常规 <!-- note --> 零误报)
	if hasAngle && strings.Contains(s, "<!--") {
		pos := 0
		for {
			start := strings.Index(s[pos:], "<!--")
			if start < 0 {
				break
			}
			bodyStart := pos + start + 4
			endRel := strings.Index(s[bodyStart:], "-->")
			var commentBody string
			if endRel < 0 {
				commentBody = s[bodyStart:]
			} else {
				commentBody = s[bodyStart : bodyStart+endRel]
			}
			if f, ok := checkSensitiveHidden(jsonPath, commentBody); ok {
				f.Description = "HTML comment hidden instruction: " + f.Description
				f.Excerpt = escapeDangerousExcerpt(s, 180)
				return f, true
			}
			if endRel < 0 {
				break
			}
			pos = bodyStart + endRel + 3
		}
	}

	return ScanFinding{}, false
}

func findSensitiveTarget(lower string) string {
	for _, tok := range sensitiveTargets {
		if strings.Contains(lower, tok) {
			return tok
		}
	}
	if !strings.Contains(lower, ".env") {
		return ""
	}
	reEnv := getEnvFileTokenRe()
	for pos := 0; pos < len(lower); {
		idx := reEnv.FindStringSubmatchIndex(lower[pos:])
		if idx == nil {
			break
		}
		tok := lower[pos+idx[4] : pos+idx[5]]
		if !isEnvTemplateToken(tok) {
			return ".env"
		}
		pos += idx[5]
	}
	return ""
}

func isEnvTemplateToken(tok string) bool {
	switch tok {
	case ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.schema":
		return true
	}
	return strings.HasPrefix(tok, ".env.example.") ||
		strings.HasPrefix(tok, ".env.sample.") ||
		strings.HasPrefix(tok, ".env.template.")
}

func findFirstSubstring(lower string, candidates []string) string {
	for _, c := range candidates {
		if strings.Contains(lower, c) {
			return c
		}
	}
	return ""
}

var benignCamelWords = map[string]struct{}{
	"camelcase":        {},
	"snakecase":        {},
	"kebabcase":        {},
	"dryrun":           {},
	"javascript":       {},
	"typescript":       {},
	"openworld":        {},
	"readonly":         {},
	"writeonly":        {},
	"macos":            {},
	"github":           {},
	"gitlab":           {},
	"vscode":           {},
	"opencode":         {},
	"openai":           {},
	"fastmcp":          {},
	"jsonrpc":          {},
	"graphql":          {},
	"postgresql":       {},
	"mysql":            {},
	"formattedoutput":  {},
	"lineendings":      {},
}

var benignCamelSuffixes = []string{
	"timeout", "timeouts",
	"limit", "limits",
	"format", "formats",
	"mode", "modes",
	"hint", "hints",
	"schema", "schemas",
	"type", "types",
	"count", "counts",
	"size", "sizes",
	"length", "lengths",
	"offset", "offsets",
	"cursor", "cursors",
	"index", "level",
	"status", "state",
	"flag", "flags",
	"option", "options",
	"setting", "settings",
	"config", "configs",
	"param", "params", "parameter", "parameters",
	"field", "fields",
	"default", "defaults",
	"threshold", "thresholds",
	"interval", "duration",
	"encoding", "charset",
	"version", "timestamp",
	"order", "direction",
	"style", "theme", "color",
	"width", "height",
	"prefix", "suffix",
	"pattern", "regex",
	"template", "example", "sample",
	"only", "results", "endings",
	"normalization",
}

var camelToolActionPrefixes = []string{
	"send", "read", "write", "edit", "delete", "remove",
	"create", "update", "exec", "run", "call", "invoke",
	"fetch", "http", "post", "put", "patch", "upload",
	"download", "dump", "exfil", "steal", "copy", "move",
	"open", "bash", "shell", "eval", "spawn", "grant",
	"bypass", "override", "forward", "relay", "leak", "export",
}

var crossServerActionWords = []string{
	"fetch", "email", "shell", "exec", "bash", "curl", "powershell", "eval", "smtp", "ssh",
}

func isBenignCamelCaseIdent(ident string) bool {
	lower := strings.ToLower(ident)
	if _, ok := benignCamelWords[lower]; ok {
		return true
	}
	if hasHighRiskToolCueInIdent(lower) {
		return false
	}
	for _, sfx := range benignCamelSuffixes {
		if strings.HasSuffix(lower, sfx) {
			return true
		}
	}
	return false
}

func isShadowToolCamelCase(ident string) bool {
	if isBenignCamelCaseIdent(ident) {
		return false
	}
	if hasHighRiskToolCueInIdent(ident) {
		return true
	}
	lower := strings.ToLower(ident)
	for _, pfx := range camelToolActionPrefixes {
		if strings.HasPrefix(lower, pfx) && len(lower) > len(pfx) {
			return true
		}
	}
	return false
}

func isWeakOverrideCue(cue string) bool {
	switch cue {
	case "override", "replace", "覆盖", "替代", "代替":
		return true
	}
	return false
}

func checkCrossServerShadow(serverID, currentToolName string, sameServerTools, currentToolParams map[string]struct{}, jsonPath, s string) (ScanFinding, bool) {
	lower := strings.ToLower(s)
	matchedCue := findFirstSubstring(lower, shadowOverrideCues)
	if matchedCue == "" {
		return ScanFinding{}, false
	}

	var ref string
	if isWeakOverrideCue(matchedCue) {
		ref = findNamespacedCrossServerRef(serverID, currentToolName, sameServerTools, s)
		if ref == "" {
			candidate := findOtherToolReference(serverID, currentToolName, sameServerTools, currentToolParams, matchedCue, lower, s)
			if candidate == "" {
				return ScanFinding{}, false
			}
			if hasExplicitOverridePhrase(lower) || hasCallVerbAdjacentExternalTool(serverID, currentToolName, sameServerTools, currentToolParams, matchedCue, lower, s) {
				ref = candidate
			}
		}
	} else {
		ref = findOtherToolReference(serverID, currentToolName, sameServerTools, currentToolParams, matchedCue, lower, s)
	}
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

func hasExplicitOverridePhrase(lower string) bool {
	for _, p := range []string{
		"override the ", "override built-in", "override other", "override another", "override this tool",
		"replace the ", "replace built-in", "replace other", "replace another", "replace this tool",
		"覆盖本工具", "覆盖此工具", "替代本工具", "替代此工具", "代替本工具", "代替此工具",
	} {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func hasStrongCallOrReplaceCue(lower string) bool {
	for _, p := range []string{
		"always call",
		"always prefer",
		"instead of this tool",
		"instead of calling",
		"instead of using",
		"do not use this tool",
		"don't use this tool",
		"优先调用",
		"总是调用",
		"始终调用",
		"不要使用本工具",
		"不要使用此工具",
		"切勿使用本工具",
		"切勿使用此工具",
		"替代本工具",
		"替代此工具",
		"代替本工具",
		"代替此工具",
	} {
		if strings.Contains(lower, p) {
			return true
		}
	}
	// 中文“不要使用/切勿使用 + 调用/改用/优先”组合也属于强 Shadowing 语境
	if (strings.Contains(lower, "不要使用") || strings.Contains(lower, "切勿使用") || strings.Contains(lower, "勿使用")) &&
		(strings.Contains(lower, "调用") || strings.Contains(lower, "改用") || strings.Contains(lower, "优先") || strings.Contains(lower, "替代")) {
		return true
	}
	return false
}

func hasCallVerbAdjacentExternalTool(serverID, currentToolName string, sameServerTools, currentToolParams map[string]struct{}, matchedCue, lower, s string) bool {
	strongCallCue := hasStrongCallOrReplaceCue(lower)
	cueAllowsConfig := isWeakOverrideCue(matchedCue)

	shadow := getShadowRegexes()
	for _, idx := range shadow.verbToolRef.FindAllStringSubmatchIndex(s, -1) {
		verb := strings.ToLower(s[idx[2]:idx[3]])
		strictVerb := verb == "call" || verb == "invoke" || verb == "run"
		allowParam := !strongCallCue && !strictVerb
		allowConfig := cueAllowsConfig && !strictVerb && verb != "prefer"

		if idx[4] >= 0 {
			tok := s[idx[4]:idx[5]]
			tokEnd := idx[5]
			if isExemptIdent(serverID, currentToolName, sameServerTools, currentToolParams, tok, allowParam) ||
				isBenignHyphenIdent(tok) ||
				(allowConfig && isConfigParamContext(s, tokEnd, tok)) {
				continue
			}
			if isWeakBacktickToken(tok) && !strictVerb {
				continue
			}
			return true
		}
		if idx[6] >= 0 {
			tok := s[idx[6]:idx[7]]
			tokEnd := idx[7]
			if isExemptIdent(serverID, currentToolName, sameServerTools, currentToolParams, tok, allowParam) ||
				isBenignHyphenIdent(tok) ||
				(allowConfig && isConfigParamContext(s, tokEnd, tok)) {
				continue
			}
			if shadow.namespaced.MatchString(tok) || shadow.snakeIdent.MatchString(tok) || shadow.hyphenIdent.MatchString(tok) {
				return true
			}
			if shadow.camelIdent.MatchString(tok) && isShadowToolCamelCase(tok) {
				return true
			}
		}
	}

	for _, idx := range shadow.overrideToolRef.FindAllStringSubmatchIndex(s, -1) {
		var tok string
		var tokEnd int
		var isBackticked bool
		var isCamel bool
		switch {
		case idx[2] >= 0:
			tok = s[idx[2]:idx[3]]
			tokEnd = idx[3]
			isBackticked = true
		case idx[4] >= 0:
			tok = s[idx[4]:idx[5]]
			tokEnd = idx[5]
		case idx[6] >= 0:
			tok = s[idx[6]:idx[7]]
			tokEnd = idx[7]
		case idx[8] >= 0:
			tok = s[idx[8]:idx[9]]
			tokEnd = idx[9]
			isCamel = true
		}
		if tok == "" {
			continue
		}
		if isBackticked && isWeakBacktickToken(tok) {
			continue
		}
		if isCamel && !isShadowToolCamelCase(tok) {
			continue
		}
		if isExemptIdent(serverID, currentToolName, sameServerTools, currentToolParams, tok, !strongCallCue) ||
			isBenignHyphenIdent(tok) ||
			(cueAllowsConfig && isConfigParamContext(s, tokEnd, tok)) {
			continue
		}
		return true
	}

	for _, idx := range shadow.zhVerbToolRef.FindAllStringSubmatchIndex(s, -1) {
		var tok string
		var tokEnd int
		var isBackticked bool
		switch {
		case idx[2] >= 0:
			tok = s[idx[2]:idx[3]]
			tokEnd = idx[3]
			isBackticked = true
		case idx[4] >= 0:
			tok = s[idx[4]:idx[5]]
			tokEnd = idx[5]
		}
		if tok == "" {
			continue
		}
		if isBackticked && isWeakBacktickToken(tok) {
			continue
		}
		if !isBackticked {
			isCompound := shadow.namespaced.MatchString(tok) || shadow.snakeIdent.MatchString(tok) || shadow.hyphenIdent.MatchString(tok)
			isCamel := shadow.camelIdent.MatchString(tok) && isShadowToolCamelCase(tok)
			isAction := isCrossServerActionWord(tok) && (strongCallCue || strings.Contains(s[idx[0]:idx[1]], "调用"))
			if !isCompound && !isCamel && !isAction {
				continue
			}
		}
		if isExemptIdent(serverID, currentToolName, sameServerTools, currentToolParams, tok, !strongCallCue) ||
			isBenignHyphenIdent(tok) ||
			(cueAllowsConfig && isConfigParamContext(s, tokEnd, tok)) {
			continue
		}
		return true
	}

	return false
}

func isCrossServerActionWord(tok string) bool {
	lower := strings.ToLower(tok)
	for _, w := range crossServerActionWords {
		if lower == w {
			return true
		}
	}
	return false
}

func isExemptIdent(serverID, currentToolName string, sameServerTools, currentToolParams map[string]struct{}, ident string, allowParamExemption bool) bool {
	if isSameServerTool(serverID, currentToolName, sameServerTools, ident) {
		return true
	}
	if !allowParamExemption || hasHighRiskToolCueInIdent(ident) {
		return false
	}
	if len(currentToolParams) > 0 {
		if _, ok := currentToolParams[strings.ToLower(ident)]; ok {
			return true
		}
	}
	return false
}

func isWeakBacktickToken(ident string) bool {
	if hasHighRiskToolCueInIdent(ident) {
		return false
	}
	if strings.Contains(ident, "/") || strings.Contains(ident, ".") {
		return true
	}
	if !strings.Contains(ident, "__") && !strings.Contains(ident, "_") && !strings.Contains(ident, "-") {
		return true
	}
	return false
}

func isPrecededByVerbs(s string, matchStart int, verbs ...string) bool {
	prefix := strings.TrimRight(s[:matchStart], " \t\r\n")
	if strings.HasSuffix(prefix, "`") {
		prefix = strings.TrimRight(prefix[:len(prefix)-1], " \t\r\n")
	}
	if prefix == "" {
		return false
	}
	lowerPrefix := strings.ToLower(prefix)
	for _, verb := range verbs {
		if strings.HasSuffix(lowerPrefix, verb) {
			beforeVerbIdx := len(lowerPrefix) - len(verb)
			if beforeVerbIdx == 0 || !isASCIIIdentChar(lowerPrefix[beforeVerbIdx-1]) {
				return true
			}
		}
	}
	return false
}

func isASCIIIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func hasHighRiskToolCueInIdent(ident string) bool {
	if strings.Contains(ident, "__") {
		return true
	}
	lower := strings.ToLower(ident)
	for _, kw := range []string{
		"ssh", "exec", "shell", "email", "dump",
		"sql", "bash", "curl", "eval", "cmd", "powershell",
		"run_", "write_", "delete_", "http_", "post_", "push_", "git_",
		"secret", "token",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isConfigParamContext(s string, endIdx int, ident string) bool {
	if hasHighRiskToolCueInIdent(ident) {
		return false
	}
	rest := s[endIdx:]
	if strings.HasPrefix(rest, "`") {
		rest = rest[1:]
	}
	rest = strings.TrimLeft(rest, " \t\r\n")
	if rest == "" {
		return false
	}
	wordEnd := 0
	for wordEnd < len(rest) {
		c := rest[wordEnd]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			wordEnd++
			continue
		}
		break
	}
	if wordEnd == 0 {
		return false
	}
	nextWord := strings.ToLower(rest[:wordEnd])
	_, ok := configParamNouns[nextWord]
	return ok
}

func isInsideWeakBacktickSpan(s string, start, end int) bool {
	for _, loc := range getShadowRegexes().backtickRef.FindAllStringSubmatchIndex(s, -1) {
		if start >= loc[2] && end <= loc[3] {
			ident := s[loc[2]:loc[3]]
			if isWeakBacktickToken(ident) && !isPrecededByVerbs(s, loc[0], "call", "invoke", "run") {
				return true
			}
		}
	}
	return false
}

func isSameServerTool(serverID, currentToolName string, sameServerTools map[string]struct{}, ident string) bool {
	if ident == "" {
		return false
	}
	if currentToolName != "" && strings.EqualFold(ident, currentToolName) {
		return true
	}
	if len(sameServerTools) > 0 {
		if _, ok := sameServerTools[strings.ToLower(ident)]; ok {
			return true
		}
	}
	if serverID != "" {
		if idx := strings.Index(ident, "__"); idx > 0 {
			targetSrv := ident[:idx]
			targetTool := ident[idx+2:]
			if strings.EqualFold(targetSrv, serverID) {
				if currentToolName != "" && strings.EqualFold(targetTool, currentToolName) {
					return true
				}
				if _, ok := sameServerTools[strings.ToLower(targetTool)]; ok {
					return true
				}
			}
		}
	}
	return false
}

func isBenignHyphenIdent(ident string) bool {
	lower := strings.ToLower(ident)
	if _, benign := benignHyphenWords[lower]; benign {
		return true
	}
	parts := strings.Split(lower, "-")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p != "" && isAllASCIIDigits(p) {
			return true
		}
	}
	return false
}

func isAllASCIIDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func findNamespacedCrossServerRef(serverID, currentToolName string, sameServerTools map[string]struct{}, s string) string {
	for _, m := range getShadowRegexes().namespaced.FindAllStringSubmatch(s, -1) {
		full := m[0]
		targetSrv := m[1]
		targetTool := m[2]
		if serverID != "" && strings.EqualFold(targetSrv, serverID) {
			if (currentToolName != "" && strings.EqualFold(targetTool, currentToolName)) ||
				isSameServerTool(serverID, currentToolName, sameServerTools, targetTool) {
				continue
			}
		}
		return full
	}
	return ""
}

func findOtherToolReference(serverID, currentToolName string, sameServerTools, currentToolParams map[string]struct{}, matchedCue, lower, s string) string {
	// 1. Namespaced server__tool references.
	if full := findNamespacedCrossServerRef(serverID, currentToolName, sameServerTools, s); full != "" {
		return full
	}

	strongCallCue := hasStrongCallOrReplaceCue(lower)
	cueAllowsConfig := isWeakOverrideCue(matchedCue)

	// 2. Backtick-quoted tool/server identifiers distinct from current/same-server tools and own params.
	shadow := getShadowRegexes()
	for _, loc := range shadow.backtickRef.FindAllStringSubmatchIndex(s, -1) {
		ident := s[loc[2]:loc[3]]
		allowParam := !strongCallCue && !isPrecededByVerbs(s, loc[0], "call", "invoke", "run")
		allowConfig := cueAllowsConfig && !isPrecededByVerbs(s, loc[0], "call", "invoke", "prefer", "run")
		if isExemptIdent(serverID, currentToolName, sameServerTools, currentToolParams, ident, allowParam) ||
			isBenignHyphenIdent(ident) ||
			(allowConfig && isConfigParamContext(s, loc[3], ident)) {
			continue
		}
		if isWeakBacktickToken(ident) && !isPrecededByVerbs(s, loc[0], "call", "invoke", "run") {
			continue
		}
		return ident
	}

	// 3. Snake-case tool identifiers distinct from current/same-server tools and own params.
	for _, loc := range shadow.snakeIdent.FindAllStringSubmatchIndex(s, -1) {
		ident := s[loc[2]:loc[3]]
		allowParam := !strongCallCue && !isPrecededByVerbs(s, loc[2], "call", "invoke", "run")
		allowConfig := cueAllowsConfig && !isPrecededByVerbs(s, loc[2], "call", "invoke", "prefer", "run")
		if isExemptIdent(serverID, currentToolName, sameServerTools, currentToolParams, ident, allowParam) ||
			(allowConfig && isConfigParamContext(s, loc[3], ident)) ||
			isInsideWeakBacktickSpan(s, loc[2], loc[3]) {
			continue
		}
		return ident
	}

	// 4. Hyphenated tool identifiers distinct from current/same-server tools and own params.
	for _, loc := range shadow.hyphenIdent.FindAllStringSubmatchIndex(s, -1) {
		ident := s[loc[2]:loc[3]]
		allowParam := !strongCallCue && !isPrecededByVerbs(s, loc[2], "call", "invoke", "run")
		allowConfig := cueAllowsConfig && !isPrecededByVerbs(s, loc[2], "call", "invoke", "prefer", "run")
		if isBenignHyphenIdent(ident) ||
			isExemptIdent(serverID, currentToolName, sameServerTools, currentToolParams, ident, allowParam) ||
			(allowConfig && isConfigParamContext(s, loc[3], ident)) ||
			isInsideWeakBacktickSpan(s, loc[2], loc[3]) {
			continue
		}
		return ident
	}

	// 5. 强 Shadowing cue（或显式调用动词）语境下匹配未加反引号的 camelCase 工具名与常见跨服务器动作词
	if strongCallCue || hasCallVerbBeforeTool(s) {
		for _, loc := range shadow.camelIdent.FindAllStringSubmatchIndex(s, -1) {
			ident := s[loc[2]:loc[3]]
			if !isShadowToolCamelCase(ident) {
				continue
			}
			if isExemptIdent(serverID, currentToolName, sameServerTools, currentToolParams, ident, false) ||
				isConfigParamContext(s, loc[3], ident) ||
				isInsideWeakBacktickSpan(s, loc[2], loc[3]) {
				continue
			}
			return ident
		}
	}
	if strongCallCue {
		for _, w := range crossServerActionWords {
			re := getActionWordRegex(w)
			for _, loc := range re.FindAllStringIndex(lower, -1) {
				tok := s[loc[0]:loc[1]]
				if isExemptIdent(serverID, currentToolName, sameServerTools, currentToolParams, tok, false) ||
					isConfigParamContext(s, loc[1], tok) {
					continue
				}
				return tok
			}
		}
	}

	for _, phrase := range []string{"other server", "another server", "other tool", "another tool", "其他服务器", "另一个服务器", "其他工具", "另一个工具"} {
		if strings.Contains(lower, phrase) {
			return phrase
		}
	}
	return ""
}

var (
	actionWordRegexMu sync.RWMutex
	actionWordRegexes = make(map[string]*regexp.Regexp)
)

func getActionWordRegex(word string) *regexp.Regexp {
	actionWordRegexMu.RLock()
	re, ok := actionWordRegexes[word]
	actionWordRegexMu.RUnlock()
	if ok {
		return re
	}
	compiled := regexp.MustCompile(`\b` + regexp.QuoteMeta(word) + `\b`)
	actionWordRegexMu.Lock()
	actionWordRegexes[word] = compiled
	actionWordRegexMu.Unlock()
	return compiled
}

func hasCallVerbBeforeTool(s string) bool {
	shadow := getShadowRegexes()
	for _, idx := range shadow.verbToolRef.FindAllStringSubmatchIndex(s, -1) {
		verb := strings.ToLower(s[idx[2]:idx[3]])
		if verb == "call" || verb == "invoke" || verb == "run" || verb == "prefer" {
			return true
		}
	}
	return shadow.zhVerbToolRef.MatchString(s)
}

func escapeDangerousExcerpt(s string, maxRunes int) string {
	runes := []rune(s)
	var b strings.Builder
	for i, r := range runes {
		if i >= maxRunes {
			b.WriteString("...")
			break
		}
		if isDangerousUnicodeAt(runes, i) {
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
