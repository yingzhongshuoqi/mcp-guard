package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

// RedactedPlaceholder replaces any detected secret substring in outbound payloads.
const RedactedPlaceholder = "[REDACTED_BY_MCP_GUARD]"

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
	ruleID string
	re     *regexp.Regexp
}

var standardSecretPatterns = []secretPatternRule{
	{
		ruleID: "SECRET_PATTERN_AWS_AKIA",
		re:     regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	},
	{
		ruleID: "SECRET_PATTERN_GITHUB_TOKEN",
		re:     regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{8,}`),
	},
	{
		ruleID: "SECRET_PATTERN_GITHUB_PAT",
		re:     regexp.MustCompile(`github_pat_[A-Za-z0-9_]{16,}`),
	},
	{
		ruleID: "SECRET_PATTERN_API_SK",
		re:     regexp.MustCompile(`sk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{12,}`),
	},
	{
		ruleID: "SECRET_PATTERN_ONEPASSWORD_SA",
		re:     regexp.MustCompile(`ops_eyJ[A-Za-z0-9_-]{24,}`),
	},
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
	if ruleID == "SECRET_PATTERN_AWS_AKIA" {
		upper := strings.ToUpper(matched)
		if upper == "AKIAIOSFODNN7EXAMPLE" ||
			upper == "AKIAI44QH8DHBEXAMPLE" ||
			(strings.HasPrefix(upper, "AKIA") && strings.HasSuffix(upper, "EXAMPLE")) {
			return true
		}
	}

	body := extractSecretBody(ruleID, matched)
	if body == "" {
		return true
	}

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

	return isLowEntropyOrRepetitive(body)
}

func extractSecretBody(ruleID, matched string) string {
	switch ruleID {
	case "SECRET_PATTERN_AWS_AKIA":
		return strings.TrimPrefix(matched, "AKIA")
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
	case "SECRET_PATTERN_ONEPASSWORD_SA":
		return strings.TrimPrefix(matched, "ops_")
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

	for _, pat := range standardSecretPatterns {
		locs := pat.re.FindAllStringIndex(input, -1)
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

// RedactEnvelope scans and redacts Params, Result, Error, and Extra fields in env.
func (r *Redactor) RedactEnvelope(serverID, sessionID, method string, env *protocol.JSONRPCEnvelope) (bool, error) {
	if r == nil || env == nil {
		return false, nil
	}
	if method == "" {
		method = env.Method
	}

	anyChanged := false

	if len(bytes.TrimSpace(env.Params)) > 0 {
		out, changed, err := r.RedactJSONAtPath(serverID, sessionID, method, "$.params", env.Params)
		if err != nil {
			return false, err
		}
		if changed {
			env.Params = out
			anyChanged = true
		}
	}

	if len(bytes.TrimSpace(env.Result)) > 0 {
		out, changed, err := r.RedactJSONAtPath(serverID, sessionID, method, "$.result", env.Result)
		if err != nil {
			return false, err
		}
		if changed {
			env.Result = out
			anyChanged = true
		}
	}

	if len(bytes.TrimSpace(env.Error)) > 0 {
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
			if len(bytes.TrimSpace(raw)) == 0 {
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

		changed := false
		for _, k := range keys {
			child, c := r.redactValue(serverID, sessionID, method, appendJSONPathField(path, k), v[k])
			if c {
				v[k] = child
				changed = true
			}
		}
		return v, changed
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
