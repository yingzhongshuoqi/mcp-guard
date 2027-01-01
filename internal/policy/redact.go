package policy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

// RedactedPlaceholder replaces any detected secret substring in outbound payloads.
const RedactedPlaceholder = "[REDACTED_BY_WARDCAGE]"

// RuleIDManagedSecret identifies leaks matched via the per-server managed secret Aho-Corasick automaton.
const RuleIDManagedSecret = "MANAGED_SECRET"

// SecretLeakEvent describes a detected outbound secret leak attempt without containing plaintext secrets.
type SecretLeakEvent struct {
	ServerID  string `json:"server_id"`
	SessionID string `json:"session_id"`
	Method    string `json:"method"`
	RuleID    string `json:"rule_id"`
	JSONPath  string `json:"json_path"`
}

type secretPatternRule struct {
	ruleID       string
	expr         string
	captureGroup int
	once         sync.Once
	re           *regexp.Regexp
}

func (r *secretPatternRule) regex() *regexp.Regexp {
	r.once.Do(func() {
		r.re = regexp.MustCompile(r.expr)
	})
	return r.re
}

var (
	standardSecretPatternsOnce sync.Once
	standardSecretPatternsVal  []*secretPatternRule
)

func getStandardSecretPatterns() []*secretPatternRule {
	standardSecretPatternsOnce.Do(func() {
		standardSecretPatternsVal = []*secretPatternRule{
			{
				ruleID: "SECRET_PATTERN_AWS_AKIA",
				expr:   `AKIA[0-9A-Z]{16}`,
			},
			{
				ruleID: "SECRET_PATTERN_AWS_STS",
				expr:   `ASIA[0-9A-Z]{16}`,
			},
			{
				ruleID: "SECRET_PATTERN_GITHUB_TOKEN",
				expr:   `gh[pousr]_[A-Za-z0-9_]{8,}`,
			},
			{
				ruleID: "SECRET_PATTERN_GITHUB_PAT",
				expr:   `github_pat_[A-Za-z0-9_]{16,}`,
			},
			{
				ruleID: "SECRET_PATTERN_API_SK",
				expr:   `sk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{12,}`,
			},
			{
				ruleID: "SECRET_PATTERN_STRIPE_KEY",
				expr:   `(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z]{16,}`,
			},
			{
				ruleID: "SECRET_PATTERN_GITLAB_TOKEN",
				expr:   `glpat-[A-Za-z0-9_-]{20,}`,
			},
			{
				ruleID: "SECRET_PATTERN_HF_TOKEN",
				expr:   `hf_[A-Za-z0-9]{20,}`,
			},
			{
				ruleID: "SECRET_PATTERN_NPM_TOKEN",
				expr:   `npm_[A-Za-z0-9]{20,}`,
			},
			{
				ruleID: "SECRET_PATTERN_PYPI_TOKEN",
				expr:   `pypi-AgE[A-Za-z0-9_-]{20,}`,
			},
			{
				ruleID: "SECRET_PATTERN_VAULT_TOKEN",
				expr:   `hvs\.[A-Za-z0-9_-]{20,}`,
			},
			{
				ruleID: "SECRET_PATTERN_SENDGRID_KEY",
				expr:   `SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`,
			},
			{
				ruleID: "SECRET_PATTERN_SLACK_WEBHOOK",
				expr:   `https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+`,
			},
			{
				ruleID: "SECRET_PATTERN_AZURE_SAS_OR_CONN",
				expr:   `(?:AccountKey|SharedAccessSignature|sig)=[A-Za-z0-9%+/=]{24,}`,
			},
			{
				ruleID: "SECRET_PATTERN_KUBECONFIG_KEY",
				expr:   `client-key-data:\s*[A-Za-z0-9+/=]{32,}`,
			},
			{
				ruleID: "SECRET_PATTERN_ONEPASSWORD_SA",
				expr:   `ops_eyJ[A-Za-z0-9_-]{24,}`,
			},
			{
				ruleID: "SECRET_PATTERN_SLACK_TOKEN",
				expr:   `xox[baprs]-[0-9A-Za-z-]{10,}`,
			},
			{
				ruleID: "SECRET_PATTERN_GCP_API_KEY",
				expr:   `AIza[0-9A-Za-z_-]{33,}`,
			},
			{
				ruleID: "SECRET_PATTERN_PEM_PRIVATE_KEY",
				expr:   `-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----(?:(?:(?:(?:\\r)?\\n|\r?\n|[ \t])+(?:(?:Proc-Type|DEK-Info):[^\r\n\\]*|[A-Za-z0-9+/=]+))*(?:(?:\\r)?\\n|\r?\n|[ \t])*-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|(?:(?:\\r)?\\n|\r?\n)[A-Za-z0-9+/=]{24,}(?:(?:(?:\\r)?\\n|\r?\n)[A-Za-z0-9+/=]+)*)`,
			},
			{
				ruleID: "SECRET_PATTERN_JWT",
				expr:   `\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{16,}\b`,
			},
			{
				ruleID:       "SECRET_PATTERN_DB_URI",
				expr:         `(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|sqlserver|jdbc:(?:postgresql|mysql|mariadb|sqlserver))://[^/\s:@]+:([^@\s]{6,})@[^\s/"']+`,
				captureGroup: 1,
			},
			{
				ruleID:       "SECRET_PATTERN_DB_URI",
				expr:         `(?:sqlserver|jdbc:(?:postgresql|mysql|mariadb|sqlserver))://[^\s"']*[;?&](?:password|pwd)=([^;&\s"']{6,})`,
				captureGroup: 1,
			},
			{
				ruleID:       "SECRET_PATTERN_HIGH_ENTROPY_SECRET",
				expr:         `(?i)(?:secret|token|api_?key|access_?key|private_?key|auth_?token|client_?secret|password|authorization|bearer)["']?\s*[:=]\s*["']?(?:bearer\s+)?([A-Za-z0-9+/=_-]{32,})["']?`,
				captureGroup: 1,
			},
		}
	})
	return standardSecretPatternsVal
}

type pemHelperRegexes struct {
	beginHeader *regexp.Regexp
	endFooter   *regexp.Regexp
	headerLine  *regexp.Regexp
}

var (
	pemHelpersOnce sync.Once
	pemHelpersVal  pemHelperRegexes

	highEntropyKeyOnce sync.Once
	highEntropyKeyVal  *regexp.Regexp
)

func getPEMHelpers() pemHelperRegexes {
	pemHelpersOnce.Do(func() {
		pemHelpersVal = pemHelperRegexes{
			beginHeader: regexp.MustCompile(`^-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`),
			endFooter:   regexp.MustCompile(`-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----$`),
			headerLine:  regexp.MustCompile(`^(?:Proc-Type|DEK-Info):[^\n]*`),
		}
	})
	return pemHelpersVal
}

func getHighEntropyKeyRe() *regexp.Regexp {
	highEntropyKeyOnce.Do(func() {
		highEntropyKeyVal = regexp.MustCompile(`(?i)(?:secret|token|api_?key|access_?key|private_?key|auth_?token|client_?secret|password|authorization|bearer)$`)
	})
	return highEntropyKeyVal
}

var benignPlaceholderSubstrings = []string{
	"your_api_key",
	"your-api-key",
	"api_key_here",
	"api-key-here",
	"your_token_here",
	"your-token-here",
	"placeholder",
	"replace_with",
	"replace-with",
	"example",
	"dummy",
	"changeme",
	"redacted",
}

func isBenignSecretMatch(ruleID, matched string) bool {
	switch ruleID {
	case "SECRET_PATTERN_AWS_AKIA":
		upper := strings.ToUpper(matched)
		if upper == "AKIAIOSFODNN7EXAMPLE" ||
			upper == "AKIAI44QH8DHBEXAMPLE" ||
			(strings.HasPrefix(upper, "AKIA") && strings.HasSuffix(upper, "EXAMPLE")) {
			return true
		}
	case "SECRET_PATTERN_AWS_STS":
		upper := strings.ToUpper(matched)
		if upper == "ASIAIOSFODNN7EXAMPLE" ||
			(strings.HasPrefix(upper, "ASIA") && strings.HasSuffix(upper, "EXAMPLE")) {
			return true
		}
	case "SECRET_PATTERN_STRIPE_KEY":
		// 排除测试环境 Stripe 密钥（sk_test_ / rk_test_），避免测试夹具误报。
		if strings.HasPrefix(matched, "sk_test_") || strings.HasPrefix(matched, "rk_test_") {
			return true
		}
	case "SECRET_PATTERN_PEM_PRIVATE_KEY":
		return isBenignPEMMatch(matched)
	case "SECRET_PATTERN_JWT":
		return isBenignJWTMatch(matched)
	case "SECRET_PATTERN_DB_URI":
		return isBenignDBURIPassword(matched)
	case "SECRET_PATTERN_HIGH_ENTROPY_SECRET":
		return !isValidHighEntropySecretValue(matched)
	}

	body := extractSecretBody(ruleID, matched)
	if body == "" {
		return true
	}
	if hasBenignPlaceholder(body) {
		return true
	}
	return isLowEntropyOrRepetitive(body)
}

func hasBenignPlaceholder(body string) bool {
	lowerBody := strings.ToLower(body)
	for _, sub := range benignPlaceholderSubstrings {
		if idx := strings.Index(lowerBody, sub); idx >= 0 {
			prefix := strings.Trim(body[:idx], "_-")
			if len(prefix) >= 12 && !isLowEntropyOrRepetitive(prefix) {
				continue
			}
			return true
		}
	}
	return false
}

func isBenignPEMMatch(matched string) bool {
	pem := getPEMHelpers()
	body := pem.beginHeader.ReplaceAllString(matched, "")
	body = pem.endFooter.ReplaceAllString(body, "")
	body = strings.ReplaceAll(body, `\r`, "")
	body = strings.ReplaceAll(body, `\n`, "\n")
	body = strings.ReplaceAll(body, "\r", "")
	if hasBenignPlaceholder(body) {
		return true
	}

	var b64 strings.Builder
	b64.Grow(len(body))
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || pem.headerLine.MatchString(trimmed) {
			continue
		}
		for i := 0; i < len(trimmed); i++ {
			c := trimmed[i]
			if c == ' ' || c == '\t' {
				continue
			}
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
				return true
			}
			b64.WriteByte(c)
		}
	}

	cleanBody := b64.String()
	if len(cleanBody) < 24 {
		return true
	}
	return isLowEntropyOrRepetitive(cleanBody)
}

func isBenignJWTMatch(matched string) bool {
	parts := strings.Split(matched, ".")
	if len(parts) != 3 {
		return true
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return true
	}
	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return true
	}
	trimmedHdr := bytes.TrimSpace(hdrBytes)
	trimmedPay := bytes.TrimSpace(payBytes)
	if !bytes.HasPrefix(trimmedHdr, []byte("{")) || !bytes.HasPrefix(trimmedPay, []byte("{")) {
		return true
	}
	if !json.Valid(trimmedHdr) || !json.Valid(trimmedPay) {
		return true
	}

	sig := parts[2]
	if len(sig) < 16 || hasBenignPlaceholder(sig) {
		return true
	}
	return isLowEntropyOrRepetitive(sig)
}

func isBenignDBURIPassword(pw string) bool {
	if len(pw) < 6 {
		return true
	}
	if strings.Contains(pw, "${") || strings.Contains(pw, "{{") || strings.HasPrefix(pw, "$") {
		return true
	}
	if strings.HasPrefix(pw, "<") && strings.HasSuffix(pw, ">") {
		return true
	}
	lower := strings.ToLower(pw)
	switch lower {
	case "password", "passwd", "secret", "password123", "your_password", "your-password":
		return true
	}
	if hasBenignPlaceholder(pw) {
		return true
	}
	return isLowEntropyOrRepetitive(pw)
}

func isValidHighEntropySecretValue(val string) bool {
	if len(val) < 32 {
		return false
	}
	// 跳过 SRI 完整性摘要、go.sum 哈希校验前缀与 Stripe 测试密钥前缀。
	lowerVal := strings.ToLower(val)
	if strings.HasPrefix(lowerVal, "sha256-") ||
		strings.HasPrefix(lowerVal, "sha384-") ||
		strings.HasPrefix(lowerVal, "sha512-") ||
		strings.HasPrefix(lowerVal, "h1:") ||
		strings.HasPrefix(val, "sk_test_") ||
		strings.HasPrefix(val, "rk_test_") {
		return false
	}
	for i := 0; i < len(val); i++ {
		if !isHighEntropyTokenByte(val[i]) {
			return false
		}
	}
	if !hasMixedSecretClasses(val) {
		return false
	}
	if hasBenignPlaceholder(val) || isHexString(val) || isUUID(val) || looksLikeFilePath(val) {
		return false
	}
	if shannonEntropy(val) < 3.8 || isLowEntropyOrRepetitive(val) {
		return false
	}
	return true
}

func isHexString(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func looksLikeFilePath(s string) bool {
	if !strings.Contains(s, "/") {
		return false
	}
	if strings.HasPrefix(s, "/") && !strings.ContainsAny(s, "+=") && strings.Count(s, "/") >= 2 {
		lowerDirs := 0
		for _, seg := range strings.Split(s[1:], "/") {
			if seg == "" {
				continue
			}
			isLowerSeg := seg[0] >= 'a' && seg[0] <= 'z'
			for i := 0; isLowerSeg && i < len(seg); i++ {
				c := seg[i]
				if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
					isLowerSeg = false
				}
			}
			if isLowerSeg {
				lowerDirs++
			}
		}
		if lowerDirs >= 2 {
			return true
		}
	}
	if !strings.HasPrefix(s, "/") && !strings.ContainsAny(s, "+=") && strings.Count(s, "/") >= 2 {
		if strings.ContainsAny(s, "_-") {
			return true
		}
		allLower := true
		for _, seg := range strings.Split(s, "/") {
			if seg == "" {
				continue
			}
			for i := 0; i < len(seg); i++ {
				c := seg[i]
				if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
					allLower = false
					break
				}
			}
			if !allLower {
				break
			}
		}
		if allLower {
			return true
		}
	}
	return false
}

func hasMixedSecretClasses(s string) bool {
	var hasLower, hasUpper, hasDigit, hasPlusSlashEq, hasUnderscoreDash bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '+' || c == '/' || c == '=':
			hasPlusSlashEq = true
		case c == '_' || c == '-':
			hasUnderscoreDash = true
		}
		if hasLower && hasUpper && (hasDigit || hasPlusSlashEq) {
			return true
		}
	}
	if (hasLower != hasUpper) && hasDigit && !hasUnderscoreDash {
		return true
	}
	return false
}

func shannonEntropy(s string) float64 {
	n := len(s)
	if n == 0 {
		return 0
	}
	var freq [256]int
	for i := 0; i < n; i++ {
		freq[s[i]]++
	}
	entropy := 0.0
	fn := float64(n)
	for _, count := range freq {
		if count == 0 {
			continue
		}
		p := float64(count) / fn
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func isHighEntropyTokenByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' || c == '_' || c == '-'
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func hasSuffixFold(s, lowerSuffix string) bool {
	if len(s) < len(lowerSuffix) {
		return false
	}
	off := len(s) - len(lowerSuffix)
	for i := 0; i < len(lowerSuffix); i++ {
		c := s[off+i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerSuffix[i] {
			return false
		}
	}
	return true
}

func isPaginationCursorKey(k string) bool {
	lower := strings.ToLower(strings.TrimSpace(k))
	if lower == "" {
		return false
	}
	return strings.HasSuffix(lower, "page_token") ||
		strings.HasSuffix(lower, "pagetoken") ||
		strings.HasSuffix(lower, "continuation_token") ||
		strings.HasSuffix(lower, "continuationtoken") ||
		strings.HasSuffix(lower, "sync_token") ||
		strings.HasSuffix(lower, "synctoken") ||
		strings.HasSuffix(lower, "next_token") ||
		strings.HasSuffix(lower, "nexttoken") ||
		strings.HasSuffix(lower, "cursor_token") ||
		strings.HasSuffix(lower, "cursortoken")
}

func isHighEntropySecretKey(k string) bool {
	lower := strings.ToLower(strings.TrimSpace(k))
	if lower == "" || isPaginationCursorKey(lower) {
		return false
	}
	return getHighEntropyKeyRe().MatchString(lower)
}

func extractMatchedAssignmentKey(input string, fullStart, valStart int) string {
	keyStart := fullStart
	for keyStart > 0 && isIdentKeyByte(input[keyStart-1]) {
		keyStart--
	}
	prefix := input[keyStart:valStart]
	if sep := strings.LastIndexAny(prefix, ":="); sep >= 0 {
		prefix = prefix[:sep]
	}
	return strings.TrimRight(prefix, " \t\r\n\"'")
}

func isIdentKeyByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func shouldScanSecretRule(ruleID, input string) bool {
	switch ruleID {
	case "SECRET_PATTERN_AWS_AKIA":
		return strings.Contains(input, "AKIA")
	case "SECRET_PATTERN_AWS_STS":
		return strings.Contains(input, "ASIA")
	case "SECRET_PATTERN_GITHUB_TOKEN":
		return strings.Contains(input, "gh") && strings.Contains(input, "_")
	case "SECRET_PATTERN_GITHUB_PAT":
		return strings.Contains(input, "github_pat_")
	case "SECRET_PATTERN_API_SK":
		return strings.Contains(input, "sk-")
	case "SECRET_PATTERN_STRIPE_KEY":
		return strings.Contains(input, "sk_live_") ||
			strings.Contains(input, "rk_live_") ||
			strings.Contains(input, "sk_test_") ||
			strings.Contains(input, "rk_test_") ||
			strings.Contains(input, "whsec_")
	case "SECRET_PATTERN_GITLAB_TOKEN":
		return strings.Contains(input, "glpat-")
	case "SECRET_PATTERN_HF_TOKEN":
		return strings.Contains(input, "hf_")
	case "SECRET_PATTERN_NPM_TOKEN":
		return strings.Contains(input, "npm_")
	case "SECRET_PATTERN_PYPI_TOKEN":
		return strings.Contains(input, "pypi-AgE")
	case "SECRET_PATTERN_VAULT_TOKEN":
		return strings.Contains(input, "hvs.")
	case "SECRET_PATTERN_SENDGRID_KEY":
		return strings.Contains(input, "SG.")
	case "SECRET_PATTERN_SLACK_WEBHOOK":
		return strings.Contains(input, "hooks.slack.com/services/")
	case "SECRET_PATTERN_AZURE_SAS_OR_CONN":
		return strings.Contains(input, "AccountKey=") ||
			strings.Contains(input, "SharedAccessSignature=") ||
			strings.Contains(input, "sig=")
	case "SECRET_PATTERN_KUBECONFIG_KEY":
		return strings.Contains(input, "client-key-data:")
	case "SECRET_PATTERN_ONEPASSWORD_SA":
		return strings.Contains(input, "ops_eyJ")
	case "SECRET_PATTERN_SLACK_TOKEN":
		return strings.Contains(input, "xox")
	case "SECRET_PATTERN_GCP_API_KEY":
		return strings.Contains(input, "AIza")
	case "SECRET_PATTERN_PEM_PRIVATE_KEY":
		return strings.Contains(input, "-----BEGIN ") && strings.Contains(input, "PRIVATE KEY-----")
	case "SECRET_PATTERN_JWT":
		return strings.Contains(input, "eyJ")
	case "SECRET_PATTERN_DB_URI":
		if !strings.Contains(input, "://") {
			return false
		}
		return strings.Contains(input, "postgres") ||
			strings.Contains(input, "mysql") ||
			strings.Contains(input, "mariadb") ||
			strings.Contains(input, "mongodb") ||
			strings.Contains(input, "redis") ||
			strings.Contains(input, "amqp") ||
			strings.Contains(input, "sqlserver://") ||
			strings.Contains(input, "jdbc:")
	case "SECRET_PATTERN_HIGH_ENTROPY_SECRET":
		return strings.ContainsAny(input, ":=")
	default:
		return true
	}
}

func hasSecretKeySuffixBefore(input string, sepIdx int) bool {
	p := sepIdx
	for p > 0 && isASCIIWhitespace(input[p-1]) {
		p--
	}
	if p > 0 && (input[p-1] == '"' || input[p-1] == '\'') {
		p--
	}
	head := input[:p]
	return hasSuffixFold(head, "key") ||
		hasSuffixFold(head, "token") ||
		hasSuffixFold(head, "secret") ||
		hasSuffixFold(head, "password") ||
		hasSuffixFold(head, "authorization") ||
		hasSuffixFold(head, "bearer")
}

func scanHighEntropyValueAfter(input string, afterSep int) (int, int, bool) {
	p := afterSep
	n := len(input)
	for p < n && isASCIIWhitespace(input[p]) {
		p++
	}
	if p < n && (input[p] == '"' || input[p] == '\'') {
		p++
	}
	if p+7 <= n && strings.EqualFold(input[p:p+6], "bearer") && isASCIIWhitespace(input[p+6]) {
		p += 7
		for p < n && isASCIIWhitespace(input[p]) {
			p++
		}
	}
	valStart := p
	var hasLower, hasUpper, hasDigit, hasPlusSlashEq, hasUnderscoreDash bool
	for p < n {
		c := input[p]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '+' || c == '/' || c == '=':
			hasPlusSlashEq = true
		case c == '_' || c == '-':
			hasUnderscoreDash = true
		default:
			goto done
		}
		p++
	}
done:
	if p-valStart < 32 {
		return valStart, p, false
	}
	mixed := (hasLower && hasUpper && (hasDigit || hasPlusSlashEq)) ||
		((hasLower != hasUpper) && hasDigit && !hasUnderscoreDash)
	return valStart, p, mixed
}

func findHighEntropySecretLocs(re *regexp.Regexp, input string) [][]int {
	if len(input) <= 4096 {
		return re.FindAllStringSubmatchIndex(input, -1)
	}
	type winRange struct {
		start int
		end   int
	}
	var windows []winRange
	n := len(input)
	for i := 0; i < n; i++ {
		if input[i] != ':' && input[i] != '=' {
			continue
		}
		if !hasSecretKeySuffixBefore(input, i) {
			continue
		}
		sepIdx := i
		_, valEnd, ok := scanHighEntropyValueAfter(input, sepIdx+1)
		if valEnd-1 > i {
			i = valEnd - 1
		}
		if !ok {
			continue
		}
		wStart := sepIdx - 128
		if wStart < 0 {
			wStart = 0
		}
		wEnd := valEnd
		if wEnd < n && (input[wEnd] == '"' || input[wEnd] == '\'') {
			wEnd++
		}
		if len(windows) > 0 && wStart <= windows[len(windows)-1].end {
			if wEnd > windows[len(windows)-1].end {
				windows[len(windows)-1].end = wEnd
			}
		} else {
			windows = append(windows, winRange{start: wStart, end: wEnd})
		}
	}
	if len(windows) == 0 {
		return nil
	}
	var allLocs [][]int
	for _, w := range windows {
		subLocs := re.FindAllStringSubmatchIndex(input[w.start:w.end], -1)
		for _, loc := range subLocs {
			adj := make([]int, len(loc))
			for j, idx := range loc {
				if idx >= 0 {
					adj[j] = idx + w.start
				} else {
					adj[j] = -1
				}
			}
			allLocs = append(allLocs, adj)
		}
	}
	return allLocs
}

func extractSecretBody(ruleID, matched string) string {
	switch ruleID {
	case "SECRET_PATTERN_AWS_AKIA":
		return strings.TrimPrefix(matched, "AKIA")
	case "SECRET_PATTERN_AWS_STS":
		return strings.TrimPrefix(matched, "ASIA")
	case "SECRET_PATTERN_GITHUB_TOKEN":
		if idx := strings.IndexByte(matched, '_'); idx >= 0 {
			return matched[idx+1:]
		}
		return matched
	case "SECRET_PATTERN_GITHUB_PAT":
		return strings.TrimPrefix(matched, "github_pat_")
	case "SECRET_PATTERN_API_SK":
		if strings.HasPrefix(matched, "sk-proj-") {
			return strings.TrimPrefix(matched, "sk-proj-")
		}
		if strings.HasPrefix(matched, "sk-ant-api") {
			rest := strings.TrimPrefix(matched, "sk-ant-api")
			if idx := strings.IndexByte(rest, '-'); idx >= 0 {
				return rest[idx+1:]
			}
			return rest
		}
		return strings.TrimPrefix(matched, "sk-")
	case "SECRET_PATTERN_STRIPE_KEY":
		if strings.HasPrefix(matched, "whsec_") {
			return strings.TrimPrefix(matched, "whsec_")
		}
		if len(matched) > 8 {
			return matched[8:]
		}
		return matched
	case "SECRET_PATTERN_GITLAB_TOKEN":
		return strings.TrimPrefix(matched, "glpat-")
	case "SECRET_PATTERN_HF_TOKEN":
		return strings.TrimPrefix(matched, "hf_")
	case "SECRET_PATTERN_NPM_TOKEN":
		return strings.TrimPrefix(matched, "npm_")
	case "SECRET_PATTERN_PYPI_TOKEN":
		return strings.TrimPrefix(matched, "pypi-AgE")
	case "SECRET_PATTERN_VAULT_TOKEN":
		return strings.TrimPrefix(matched, "hvs.")
	case "SECRET_PATTERN_SENDGRID_KEY":
		return strings.TrimPrefix(matched, "SG.")
	case "SECRET_PATTERN_SLACK_WEBHOOK":
		if idx := strings.LastIndexByte(matched, '/'); idx >= 0 && idx+1 < len(matched) {
			return matched[idx+1:]
		}
		return matched
	case "SECRET_PATTERN_AZURE_SAS_OR_CONN":
		if idx := strings.IndexByte(matched, '='); idx >= 0 && idx+1 < len(matched) {
			return matched[idx+1:]
		}
		return matched
	case "SECRET_PATTERN_KUBECONFIG_KEY":
		if idx := strings.IndexByte(matched, ':'); idx >= 0 && idx+1 < len(matched) {
			return strings.TrimSpace(matched[idx+1:])
		}
		return matched
	case "SECRET_PATTERN_ONEPASSWORD_SA":
		return strings.TrimPrefix(matched, "ops_")
	case "SECRET_PATTERN_SLACK_TOKEN":
		if len(matched) > 5 {
			return matched[5:]
		}
		return ""
	case "SECRET_PATTERN_GCP_API_KEY":
		return strings.TrimPrefix(matched, "AIza")
	default:
		return matched
	}
}

func isLowEntropyOrRepetitive(body string) bool {
	if !isLowEntropyOrRepetitiveWindow(body) {
		return false
	}
	if len(body) > 16 {
		return isLowEntropyOrRepetitiveWindow(body[:16])
	}
	return true
}

func isLowEntropyOrRepetitiveWindow(body string) bool {
	n := len(body)
	if n == 0 {
		return true
	}

	var freq [256]int
	distinct := 0
	maxRun := 1
	curRun := 1
	for i := 0; i < n; i++ {
		b := body[i]
		if freq[b] == 0 {
			distinct++
		}
		freq[b]++
		if i > 0 {
			if b == body[i-1] {
				curRun++
				if curRun > maxRun {
					maxRun = curRun
				}
			} else {
				curRun = 1
			}
		}
	}

	if distinct <= 2 {
		return true
	}

	entropy := 0.0
	fn := float64(n)
	for _, count := range freq {
		if count == 0 {
			continue
		}
		p := float64(count) / fn
		entropy -= p * math.Log2(p)
	}

	if entropy < 2.5 {
		return true
	}
	if maxRun >= 6 && (maxRun*2 >= n || entropy < 3.0) {
		return true
	}
	return false
}

// Redactor scans outbound strings, JSON payloads, and JSON-RPC envelopes for
// managed secrets (via Aho-Corasick) and standard secret token patterns.
type Redactor struct {
	ac     *AhoCorasick
	onLeak func(SecretLeakEvent)
}

// NewRedactor creates a Redactor with Aho-Corasick matching for managedSecrets
// combined with standard secret pattern detectors.
func NewRedactor(managedSecrets []string, onLeak func(SecretLeakEvent)) *Redactor {
	return &Redactor{
		ac:     NewAhoCorasick(managedSecrets),
		onLeak: onLeak,
	}
}

type redactionSpan struct {
	start  int
	end    int
	ruleID string
}

func spanOverlapsAny(spans []redactionSpan, start, end int) bool {
	for _, sp := range spans {
		if start < sp.end && end > sp.start {
			return true
		}
	}
	return false
}

// RedactString scans input and replaces any matched secret substrings with RedactedPlaceholder.
// It emits SecretLeakEvent entries (without plaintext secrets) via onLeak if configured.
func (r *Redactor) RedactString(serverID, sessionID, method, jsonPath, input string) (string, bool) {
	if r == nil || input == "" {
		return input, false
	}

	var spans []redactionSpan
	if r.ac != nil {
		for _, m := range r.ac.FindAll(input) {
			spans = append(spans, redactionSpan{
				start:  m.Start,
				end:    m.End,
				ruleID: RuleIDManagedSecret,
			})
		}
	}

	for _, pat := range getStandardSecretPatterns() {
		if !shouldScanSecretRule(pat.ruleID, input) {
			continue
		}
		re := pat.regex()
		if pat.captureGroup == 0 {
			locs := re.FindAllStringIndex(input, -1)
			for _, loc := range locs {
				if isBenignSecretMatch(pat.ruleID, input[loc[0]:loc[1]]) {
					continue
				}
				spans = append(spans, redactionSpan{
					start:  loc[0],
					end:    loc[1],
					ruleID: pat.ruleID,
				})
			}
			continue
		}
		var subLocs [][]int
		if pat.ruleID == "SECRET_PATTERN_HIGH_ENTROPY_SECRET" {
			subLocs = findHighEntropySecretLocs(re, input)
		} else {
			subLocs = re.FindAllStringSubmatchIndex(input, -1)
		}
		idxStart := pat.captureGroup * 2
		idxEnd := idxStart + 1
		for _, loc := range subLocs {
			if len(loc) <= idxEnd || loc[idxStart] < 0 || loc[idxEnd] <= loc[idxStart] {
				continue
			}
			start, end := loc[idxStart], loc[idxEnd]
			if pat.ruleID == "SECRET_PATTERN_HIGH_ENTROPY_SECRET" {
				if spanOverlapsAny(spans, start, end) {
					continue
				}
				if isPaginationCursorKey(extractMatchedAssignmentKey(input, loc[0], start)) {
					continue
				}
			}
			if isBenignSecretMatch(pat.ruleID, input[start:end]) {
				continue
			}
			spans = append(spans, redactionSpan{
				start:  start,
				end:    end,
				ruleID: pat.ruleID,
			})
		}
	}

	if len(spans) == 0 {
		return input, false
	}

	if r.onLeak != nil {
		emitted := make(map[string]struct{})
		for _, sp := range spans {
			if _, seen := emitted[sp.ruleID]; seen {
				continue
			}
			emitted[sp.ruleID] = struct{}{}
			r.onLeak(SecretLeakEvent{
				ServerID:  serverID,
				SessionID: sessionID,
				Method:    method,
				RuleID:    sp.ruleID,
				JSONPath:  jsonPath,
			})
		}
	}

	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})

	// Merge overlapping or nested intervals while keeping strictly adjacent distinct secrets separated.
	merged := make([]redactionSpan, 0, len(spans))
	for _, sp := range spans {
		if len(merged) == 0 {
			merged = append(merged, sp)
			continue
		}
		last := &merged[len(merged)-1]
		if sp.start < last.end {
			if sp.end > last.end {
				last.end = sp.end
			}
		} else {
			merged = append(merged, sp)
		}
	}

	var b strings.Builder
	b.Grow(len(input))
	cursor := 0
	for _, sp := range merged {
		if sp.start > cursor {
			b.WriteString(input[cursor:sp.start])
		}
		b.WriteString(RedactedPlaceholder)
		cursor = sp.end
	}
	if cursor < len(input) {
		b.WriteString(input[cursor:])
	}
	return b.String(), true
}

// RedactJSON walks a raw JSON value from root "$" and redacts all secret matches
// in string leaves while preserving non-string JSON types (including json.Number).
// If no secrets are detected, it returns raw unmodified.
func (r *Redactor) RedactJSON(serverID, sessionID, method string, raw json.RawMessage) (json.RawMessage, bool, error) {
	return r.RedactJSONAtPath(serverID, sessionID, method, "$", raw)
}

// RedactJSONAtPath walks raw starting from basePath and redacts all secret matches
// in string leaves while preserving non-string JSON structures cleanly.
func (r *Redactor) RedactJSONAtPath(serverID, sessionID, method, basePath string, raw json.RawMessage) (json.RawMessage, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if r == nil || len(trimmed) == 0 {
		return raw, false, nil
	}
	if basePath == "" {
		basePath = "$"
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, false, fmt.Errorf("decode json for redaction: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false, fmt.Errorf("unexpected trailing JSON token during redaction")
	}

	redactedVal, changed := r.redactValue(serverID, sessionID, method, basePath, val)
	if !changed {
		return raw, false, nil
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(redactedVal); err != nil {
		return nil, false, fmt.Errorf("encode redacted json: %w", err)
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), true, nil
}

var (
	secretCueAKIA          = []byte("AKIA")
	secretCueASIA          = []byte("ASIA")
	secretCueGHP           = []byte("ghp_")
	secretCueGHO           = []byte("gho_")
	secretCueGHU           = []byte("ghu_")
	secretCueGHS           = []byte("ghs_")
	secretCueGHR           = []byte("ghr_")
	secretCueGitHubPAT     = []byte("github_pat_")
	secretCueSK            = []byte("sk-")
	secretCueStripeLiveSK  = []byte("sk_live_")
	secretCueStripeLiveRK  = []byte("rk_live_")
	secretCueStripeWhsec   = []byte("whsec_")
	secretCueGitLab        = []byte("glpat-")
	secretCueHF            = []byte("hf_")
	secretCueNPM           = []byte("npm_")
	secretCuePyPI          = []byte("pypi-AgE")
	secretCueVault         = []byte("hvs.")
	secretCueSendGrid      = []byte("SG.")
	secretCueAzureKey      = []byte("AccountKey=")
	secretCueAzureSAS      = []byte("SharedAccessSignature=")
	secretCueAzureSig      = []byte("sig=")
	secretCueKubeKey       = []byte("client-key-data:")
	secretCueOps           = []byte("ops_eyJ")
	secretCueXox           = []byte("xox")
	secretCueAIza          = []byte("AIza")
	secretCuePrivateKey    = []byte("PRIVATE KEY")
	secretCueEyJ           = []byte("eyJ")
	secretCueSchemeSep     = []byte("://")
)

func containsFoldASCII(haystack []byte, lowerNeedle string) bool {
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

func mightContainSecretRaw(raw []byte) bool {
	if bytes.IndexByte(raw, '\\') >= 0 {
		return true
	}
	if bytes.Contains(raw, secretCueAKIA) ||
		bytes.Contains(raw, secretCueASIA) ||
		bytes.Contains(raw, secretCueGHP) ||
		bytes.Contains(raw, secretCueGHO) ||
		bytes.Contains(raw, secretCueGHU) ||
		bytes.Contains(raw, secretCueGHS) ||
		bytes.Contains(raw, secretCueGHR) ||
		bytes.Contains(raw, secretCueGitHubPAT) ||
		bytes.Contains(raw, secretCueSK) ||
		bytes.Contains(raw, secretCueStripeLiveSK) ||
		bytes.Contains(raw, secretCueStripeLiveRK) ||
		bytes.Contains(raw, secretCueStripeWhsec) ||
		bytes.Contains(raw, secretCueGitLab) ||
		bytes.Contains(raw, secretCueHF) ||
		bytes.Contains(raw, secretCueNPM) ||
		bytes.Contains(raw, secretCuePyPI) ||
		bytes.Contains(raw, secretCueVault) ||
		bytes.Contains(raw, secretCueSendGrid) ||
		bytes.Contains(raw, secretCueAzureKey) ||
		bytes.Contains(raw, secretCueAzureSAS) ||
		bytes.Contains(raw, secretCueAzureSig) ||
		bytes.Contains(raw, secretCueKubeKey) ||
		bytes.Contains(raw, secretCueOps) ||
		bytes.Contains(raw, secretCueXox) ||
		bytes.Contains(raw, secretCueAIza) ||
		bytes.Contains(raw, secretCuePrivateKey) ||
		bytes.Contains(raw, secretCueEyJ) ||
		bytes.Contains(raw, secretCueSchemeSep) {
		return true
	}
	return containsFoldASCII(raw, "secret") ||
		containsFoldASCII(raw, "token") ||
		containsFoldASCII(raw, "key") ||
		containsFoldASCII(raw, "password") ||
		containsFoldASCII(raw, "authorization") ||
		containsFoldASCII(raw, "bearer")
}

// RedactEnvelope scans and redacts Params, Result, Error, and Extra fields in env.
func (r *Redactor) RedactEnvelope(serverID, sessionID, method string, env *protocol.JSONRPCEnvelope) (bool, error) {
	if r == nil || env == nil {
		return false, nil
	}
	if method == "" {
		method = env.Method
	}

	noManagedSecrets := r.ac.PatternCount() == 0
	anyChanged := false

	if trimmed := bytes.TrimSpace(env.Params); len(trimmed) > 0 && (!noManagedSecrets || mightContainSecretRaw(trimmed)) {
		out, changed, err := r.RedactJSONAtPath(serverID, sessionID, method, "$.params", env.Params)
		if err != nil {
			return false, err
		}
		if changed {
			env.Params = out
			anyChanged = true
		}
	}

	if trimmed := bytes.TrimSpace(env.Result); len(trimmed) > 0 && (!noManagedSecrets || mightContainSecretRaw(trimmed)) {
		out, changed, err := r.RedactJSONAtPath(serverID, sessionID, method, "$.result", env.Result)
		if err != nil {
			return false, err
		}
		if changed {
			env.Result = out
			anyChanged = true
		}
	}

	if trimmed := bytes.TrimSpace(env.Error); len(trimmed) > 0 && (!noManagedSecrets || mightContainSecretRaw(trimmed)) {
		out, changed, err := r.RedactJSONAtPath(serverID, sessionID, method, "$.error", env.Error)
		if err != nil {
			return false, err
		}
		if changed {
			env.Error = out
			anyChanged = true
		}
	}

	if len(env.Extra) > 0 {
		keys := make([]string, 0, len(env.Extra))
		for k := range env.Extra {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			raw := env.Extra[k]
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) == 0 || (noManagedSecrets && !mightContainSecretRaw(trimmed)) {
				continue
			}
			out, changed, err := r.RedactJSONAtPath(serverID, sessionID, method, appendJSONPathField("$", k), raw)
			if err != nil {
				return false, err
			}
			if changed {
				env.Extra[k] = out
				anyChanged = true
			}
		}
	}

	return anyChanged, nil
}

func (r *Redactor) redactValue(serverID, sessionID, method, path string, val any) (any, bool) {
	switch v := val.(type) {
	case string:
		redacted, changed := r.RedactString(serverID, sessionID, method, path, v)
		return redacted, changed
	case map[string]any:
		if len(v) == 0 {
			return v, false
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		type redactedEntry struct {
			key string
			val any
		}
		entries := make([]redactedEntry, 0, len(keys))
		changed := false
		for _, k := range keys {
			fieldPath := appendJSONPathField(path, k)
			newK, kChanged := r.RedactString(serverID, sessionID, method, fieldPath+"#key", k)
			newV, vChanged := r.redactValue(serverID, sessionID, method, fieldPath, v[k])
			if !vChanged {
				if strVal, ok := newV.(string); ok && isHighEntropySecretKey(k) {
					if candidate, prefix, hasBearer := stripBearerPrefix(strVal); hasBearer && isValidHighEntropySecretValue(candidate) {
						if r.onLeak != nil {
							r.onLeak(SecretLeakEvent{
								ServerID:  serverID,
								SessionID: sessionID,
								Method:    method,
								RuleID:    "SECRET_PATTERN_HIGH_ENTROPY_SECRET",
								JSONPath:  fieldPath,
							})
						}
						newV = prefix + RedactedPlaceholder
						vChanged = true
					} else if isValidHighEntropySecretValue(strVal) {
						if r.onLeak != nil {
							r.onLeak(SecretLeakEvent{
								ServerID:  serverID,
								SessionID: sessionID,
								Method:    method,
								RuleID:    "SECRET_PATTERN_HIGH_ENTROPY_SECRET",
								JSONPath:  fieldPath,
							})
						}
						newV = RedactedPlaceholder
						vChanged = true
					}
				}
			}
			if kChanged || vChanged {
				changed = true
			}
			entries = append(entries, redactedEntry{key: newK, val: newV})
		}
		if !changed {
			return v, false
		}

		out := make(map[string]any, len(entries))
		for _, e := range entries {
			key := e.key
			if _, exists := out[key]; exists {
				suffix := 2
				for {
					candidate := e.key + "#" + strconv.Itoa(suffix)
					if _, taken := out[candidate]; !taken {
						key = candidate
						break
					}
					suffix++
				}
			}
			out[key] = e.val
		}
		return out, true
	case []any:
		if len(v) == 0 {
			return v, false
		}
		changed := false
		for i := range v {
			child, c := r.redactValue(serverID, sessionID, method, path+"["+strconv.Itoa(i)+"]", v[i])
			if c {
				v[i] = child
				changed = true
			}
		}
		return v, changed
	default:
		// json.Number, bool, nil remain completely untouched.
		return val, false
	}
}

func stripBearerPrefix(s string) (token string, prefix string, ok bool) {
	if len(s) > 7 && strings.EqualFold(s[:6], "bearer") && isASCIIWhitespace(s[6]) {
		i := 7
		for i < len(s) && isASCIIWhitespace(s[i]) {
			i++
		}
		if i < len(s) {
			return s[i:], s[:i], true
		}
	}
	return "", "", false
}

func appendJSONPathField(base, key string) string {
	if isSimpleJSONPathKey(key) {
		return base + "." + key
	}
	return base + "[" + strconv.Quote(key) + "]"
}

func isSimpleJSONPathKey(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
