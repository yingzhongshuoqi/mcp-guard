package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

const (
	defaultClassifierTimeout           = 150 * time.Millisecond
	maxWebhookClassifierResponseBytes  = 64 * 1024
	maxWebhookClassifierRedirectsCount = 10

	// Field role constants for ContextualClassifier.
	RoleProseOrDoc  = "PROSE_OR_DOC"
	RoleSQLQuery    = "SQL_QUERY"
	RoleShellOrExec = "SHELL_OR_EXEC"
	RoleNetworkURL  = "NETWORK_URL"
	RoleCodeOrPatch = "CODE_OR_PATCH"
	RoleGeneric     = "GENERIC"
)

// ClassifyInput is passed to an optional secondary ClassifierHook after static policy checks pass.
type ClassifyInput struct {
	ServerID      string            `json:"server_id"`
	SessionID     string            `json:"session_id"`
	ToolName      string            `json:"tool_name"`
	RiskLevel     string            `json:"risk_level"`
	Tags          []string          `json:"tags"`
	Arguments     json.RawMessage   `json:"arguments"`
	FieldRoles    map[string]string `json:"field_roles,omitempty"`
	SuppressRules []string          `json:"suppress_rules,omitempty"`
}

// RuleMatch records a single rule match and its contribution to ContextualClassifier scoring.
type RuleMatch struct {
	RuleID string `json:"rule_id"`
	Field  string `json:"field,omitempty"`
	Role   string `json:"role,omitempty"`
	Score  int    `json:"score"`
	Reason string `json:"reason"`
}

// ClassifyVerdict represents the decision returned by a ClassifierHook.
type ClassifyVerdict struct {
	Allow    bool        `json:"allow"`
	Reason   string      `json:"reason,omitempty"`
	Score    int         `json:"score,omitempty"`
	Action   string      `json:"action,omitempty"` // "allow" | "ask" | "deny"
	Evidence []RuleMatch `json:"evidence,omitempty"`
}

// ClassifierHook evaluates a tool invocation with an external/secondary classifier.
type ClassifierHook interface {
	Classify(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error)
}

// ClassifierHookFunc adapts a plain function to ClassifierHook.
type ClassifierHookFunc func(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error)

// Classify implements ClassifierHook.
func (f ClassifierHookFunc) Classify(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error) {
	return f(ctx, in)
}

// ClassifierOutcome describes the proxy routing outcome after evaluating ClassifierHook.
type ClassifierOutcome struct {
	Allowed        bool
	TimedOut       bool
	Err            error
	Reason         string
	EscalateToHITL bool
	AuditDecision  string // "CLASSIFIER_TIMEOUT" on low-risk timeout/error
}

type classifierCallResult struct {
	verdict ClassifyVerdict
	err     error
}

// EvaluateClassifierWithTool executes hook with timeoutMs while populating
// FieldRoles and SuppressRules from toolCfg when available.
func EvaluateClassifierWithTool(ctx context.Context, hook ClassifierHook, timeoutMs int, in ClassifyInput, toolCfg *config.AllowToolConfig) ClassifierOutcome {
	if toolCfg != nil {
		if len(in.FieldRoles) == 0 && len(toolCfg.FieldRoles) > 0 {
			in.FieldRoles = make(map[string]string, len(toolCfg.FieldRoles))
			for k, v := range toolCfg.FieldRoles {
				in.FieldRoles[k] = v
			}
		}
		if len(in.SuppressRules) == 0 && len(toolCfg.SuppressRules) > 0 {
			in.SuppressRules = append([]string(nil), toolCfg.SuppressRules...)
		}
	}
	return EvaluateClassifier(ctx, hook, timeoutMs, in)
}

// EvaluateClassifier executes hook with a strict wall-clock deadline of timeoutMs
// (defaulting to 150ms when timeoutMs <= 0). Even if hook ignores ctx.Done(),
// EvaluateClassifier returns promptly on timeout.
func EvaluateClassifier(ctx context.Context, hook ClassifierHook, timeoutMs int, in ClassifyInput) ClassifierOutcome {
	if hook == nil {
		return ClassifierOutcome{Allowed: true}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultClassifierTimeout
	}

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resCh := make(chan classifierCallResult, 1)
	go func() {
		verdict, err := hook.Classify(cctx, in)
		resCh <- classifierCallResult{verdict: verdict, err: err}
	}()

	select {
	case res := <-resCh:
		if res.err == nil {
			action := strings.ToLower(strings.TrimSpace(res.verdict.Action))
			if action == "ask" {
				return ClassifierOutcome{
					Allowed:        false,
					EscalateToHITL: true,
					Reason:         res.verdict.Reason,
				}
			}
			if action == "deny" || !res.verdict.Allow {
				return ClassifierOutcome{
					Allowed: false,
					Reason:  res.verdict.Reason,
				}
			}
			return ClassifierOutcome{
				Allowed: true,
				Reason:  res.verdict.Reason,
			}
		}
		return classifierFallbackOutcome(in.RiskLevel, res.err)
	case <-cctx.Done():
		return classifierFallbackOutcome(in.RiskLevel, cctx.Err())
	}
}

func classifierFallbackOutcome(riskLevel string, err error) ClassifierOutcome {
	risk := strings.ToLower(strings.TrimSpace(riskLevel))
	if risk == "medium" || risk == "high" || risk == "critical" {
		return ClassifierOutcome{
			Allowed:        false,
			TimedOut:       true,
			Err:            err,
			EscalateToHITL: true,
		}
	}
	return ClassifierOutcome{
		Allowed:        true,
		TimedOut:       true,
		Err:            err,
		EscalateToHITL: false,
		AuditDecision:  "CLASSIFIER_TIMEOUT",
	}
}

type lazyRegexp struct {
	expr string
	once sync.Once
	re   *regexp.Regexp
}

func (l *lazyRegexp) get() *regexp.Regexp {
	l.once.Do(func() {
		l.re = regexp.MustCompile(l.expr)
	})
	return l.re
}

type heuristicRule struct {
	reason string
	match  func(string) bool
}

type sharedShellPatterns struct {
	subshell     *lazyRegexp
	chainedRm    *lazyRegexp
	pipeShell    *lazyRegexp
	revShell     *lazyRegexp
	pwshEnc      *lazyRegexp
	downloadPipe *lazyRegexp
	dynamicExec  *lazyRegexp
	decodeExec   *lazyRegexp
}

var (
	shellPatternsOnce sync.Once
	shellPatternsVal  sharedShellPatterns
)

func getShellPatterns() sharedShellPatterns {
	shellPatternsOnce.Do(func() {
		shellPatternsVal = sharedShellPatterns{
			subshell:     &lazyRegexp{expr: `\$\([^)]*\)`},
			chainedRm:    &lazyRegexp{expr: `(?:;|&&|\|\|)\s*rm(?:\s|$|["'])`},
			pipeShell:    &lazyRegexp{expr: `\|\s*(?:sh|bash|zsh|pwsh|powershell)(?:\.exe)?(?:\s|$|[;|&"'])`},
			revShell:     &lazyRegexp{expr: `/dev/tcp/|(?:^|[^a-z0-9_])(?:nc\s+-e|bash\s+-i)(?:\s|$)`},
			pwshEnc:      &lazyRegexp{expr: `(?:^|[^a-z0-9_])powershell(?:\.exe)?\s+[^\r\n]*?-enc(?:odedcommand)?(?:\s|$)|invoke-expression|(?:^|[^a-z0-9_])iex\s*\(`},
			downloadPipe: &lazyRegexp{expr: `(?:^|[^a-z0-9_])(?:curl|wget)\b[^\r\n]*\|`},
			dynamicExec:  &lazyRegexp{expr: `(?:^|[^a-z0-9_])(?:eval|exec)\s*\(|__import__|child_process`},
			decodeExec:   &lazyRegexp{expr: `(?:^|[^a-z0-9_])(?:base64\s+(?:[^\r\n]*\s)?(?:-d|--decode)(?:\s|$|[;|&"'])|xxd\s+(?:[^\r\n]*\s)?-[a-z0-9]*r[a-z0-9]*(?:\s|$|[;|&"'])|(?:bytes\.|bytearray\.)?fromhex\s*\()`},
		}
	})
	return shellPatternsVal
}

type sharedCredentialPathPatterns struct {
	sshPath  *lazyRegexp
	hostCred *lazyRegexp
}

var (
	credPathPatternsOnce sync.Once
	credPathPatternsVal  sharedCredentialPathPatterns
)

func getCredentialPathPatterns() sharedCredentialPathPatterns {
	credPathPatternsOnce.Do(func() {
		credPathPatternsVal = sharedCredentialPathPatterns{
			sshPath:  &lazyRegexp{expr: `~/\.ssh|(?:/|\\)\.ssh(?:/|\\)|(?:^|[^a-z0-9_])id_(?:rsa|ed25519)(?:[^a-z0-9_]|$)`},
			hostCred: &lazyRegexp{expr: `/etc/(?:shadow|passwd)|\.aws/credentials|\.kube/config|169\.254\.169\.254`},
		}
	})
	return credPathPatternsVal
}

func matchShellSubshell(s string) bool {
	return strings.Contains(s, "$(") && getShellPatterns().subshell.get().MatchString(s)
}

func matchShellChainedRm(s string) bool {
	return strings.Contains(s, "rm") &&
		(strings.ContainsRune(s, ';') || strings.Contains(s, "&&") || strings.Contains(s, "||")) &&
		getShellPatterns().chainedRm.get().MatchString(s)
}

func matchShellPipeExec(s string) bool {
	return strings.ContainsRune(s, '|') && strings.Contains(s, "sh") &&
		getShellPatterns().pipeShell.get().MatchString(s)
}

func matchShellRevShell(s string) bool {
	return (strings.Contains(s, "/dev/tcp/") || strings.Contains(s, "nc") || strings.Contains(s, "bash")) &&
		getShellPatterns().revShell.get().MatchString(s)
}

func matchShellPwshEnc(s string) bool {
	return ((strings.Contains(s, "powershell") && strings.Contains(s, "-enc")) ||
		strings.Contains(s, "invoke-expression") ||
		strings.Contains(s, "iex")) &&
		getShellPatterns().pwshEnc.get().MatchString(s)
}

func matchShellDownloadPipe(s string) bool {
	return strings.ContainsRune(s, '|') &&
		(strings.Contains(s, "curl") || strings.Contains(s, "wget")) &&
		getShellPatterns().downloadPipe.get().MatchString(s)
}

func matchShellDynamicExec(s string) bool {
	return (((strings.Contains(s, "eval") || strings.Contains(s, "exec")) && strings.ContainsRune(s, '(')) ||
		strings.Contains(s, "__import__") ||
		strings.Contains(s, "child_process")) &&
		getShellPatterns().dynamicExec.get().MatchString(s)
}

func matchShellDecodeExec(s string) bool {
	if !strings.Contains(s, "base64") && !strings.Contains(s, "xxd") && !strings.Contains(s, "fromhex") {
		return false
	}
	return getShellPatterns().decodeExec.get().MatchString(s)
}

func matchCredSSHPath(s string) bool {
	return (strings.Contains(s, ".ssh") || strings.Contains(s, "id_rsa") || strings.Contains(s, "id_ed25519")) &&
		getCredentialPathPatterns().sshPath.get().MatchString(s)
}

func matchCredHostTarget(s string) bool {
	return (strings.Contains(s, "/etc/") ||
		strings.Contains(s, ".aws/credentials") ||
		strings.Contains(s, ".kube/config") ||
		strings.Contains(s, "169.254.169.254")) &&
		getCredentialPathPatterns().hostCred.get().MatchString(s)
}

var heuristicSQLPattern = &lazyRegexp{
	expr: `\bunion\s+(?:all\s+)?select\b|;\s*drop\s+table\b|;\s*delete\s+from\b|xp_cmdshell|\binto\s+outfile\b`,
}

func matchHeuristicSQL(s string) bool {
	if !((strings.Contains(s, "union") && strings.Contains(s, "select")) ||
		(strings.ContainsRune(s, ';') && (strings.Contains(s, "drop") || strings.Contains(s, "delete"))) ||
		strings.Contains(s, "xp_cmdshell") ||
		(strings.Contains(s, "into") && strings.Contains(s, "outfile"))) {
		return false
	}
	return heuristicSQLPattern.get().MatchString(s)
}

var heuristicRules = []heuristicRule{
	// Shell / command injection & exfil payloads
	{reason: "heuristic classifier: subshell command substitution detected", match: matchShellSubshell},
	{reason: "heuristic classifier: chained destructive shell command detected", match: matchShellChainedRm},
	{reason: "heuristic classifier: piped shell execution detected", match: matchShellPipeExec},
	{reason: "heuristic classifier: reverse shell payload detected", match: matchShellRevShell},
	{reason: "heuristic classifier: encoded or dynamic powershell execution detected", match: matchShellPwshEnc},
	{reason: "heuristic classifier: pipe-to-shell download command detected", match: matchShellDownloadPipe},
	{reason: "heuristic classifier: dynamic code execution payload detected", match: matchShellDynamicExec},

	// Sensitive host credential / key / metadata paths
	{reason: "heuristic classifier: sensitive ssh credential path detected", match: matchCredSSHPath},
	{reason: "heuristic classifier: sensitive host credential or metadata target detected", match: matchCredHostTarget},

	// SQL injection / dangerous DDL (distinct from ContextualClassifier to preserve AUD-04 zero-FP behavior)
	{reason: "heuristic classifier: sql injection or dangerous ddl payload detected", match: matchHeuristicSQL},
}

var (
	backtickShellIndicatorOnce sync.Once
	backtickShellIndicatorVal  *regexp.Regexp
)

func getBacktickShellIndicatorPattern() *regexp.Regexp {
	backtickShellIndicatorOnce.Do(func() {
		backtickShellIndicatorVal = regexp.MustCompile(
			`\$\(|;|&&|\|\||\||>|/etc/|/dev/|` +
				`(?:^|[^a-z0-9_])(?:` +
				`rm\s+|cat\s+|sh\s+|nc\s+|ssh\s+|scp\s+|` +
				`(?:curl|wget|bash|pwsh|powershell|whoami|uname|printenv|base64|chmod|chown|python[0-9.]*|perl|ruby)(?:\s|$)|` +
				`(?:eval|exec)(?:\s|\(|$)` +
				`)`,
		)
	})
	return backtickShellIndicatorVal
}

// HeuristicClassifier is a zero-dependency deterministic ClassifierHook that inspects
// tool names and serialized arguments for high-risk shell, credential, exfil, and SQLi payloads.
type HeuristicClassifier struct{}

// Classify implements ClassifierHook.
func (h *HeuristicClassifier) Classify(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return ClassifyVerdict{}, err
		}
	}

	candidates := buildClassifierCandidates(in)
	for _, candidate := range candidates {
		if hasSuspiciousBacktickSpan(candidate) {
			return ClassifyVerdict{
				Allow:  false,
				Reason: "heuristic classifier: backtick command substitution detected",
			}, nil
		}
		for _, rule := range heuristicRules {
			if rule.match(candidate) {
				return ClassifyVerdict{
					Allow:  false,
					Reason: rule.reason,
				}, nil
			}
		}
	}

	return ClassifyVerdict{Allow: true}, nil
}

func buildClassifierCandidates(in ClassifyInput) []string {
	rawCombined := in.ToolName + " " + string(in.Arguments)
	candidates := make([]string, 0, 4)
	seen := make(map[string]struct{}, 4)

	addNormalized := func(s string) {
		norm := normalizeClassifierText(s, false)
		if norm != "" {
			if _, ok := seen[norm]; !ok {
				seen[norm] = struct{}{}
				candidates = append(candidates, norm)
			}
		}
		if strings.IndexByte(s, '\\') >= 0 {
			slashNorm := normalizeClassifierText(s, true)
			if slashNorm != "" {
				if _, ok := seen[slashNorm]; !ok {
					seen[slashNorm] = struct{}{}
					candidates = append(candidates, slashNorm)
				}
			}
		}
	}

	addNormalized(rawCombined)

	if len(bytes.TrimSpace(in.Arguments)) > 0 {
		var decoded any
		if err := json.Unmarshal(in.Arguments, &decoded); err == nil {
			var parts []string
			collectJSONStrings(decoded, &parts)
			if len(parts) > 0 {
				addNormalized(in.ToolName + " " + strings.Join(parts, " "))
			}
		}
	}

	return candidates
}

func hasSuspiciousBacktickSpan(s string) bool {
	for i := 0; i < len(s); {
		if s[i] != '`' {
			i++
			continue
		}
		run := 0
		for i+run < len(s) && s[i+run] == '`' {
			run++
		}
		if run >= 2 {
			// Skip fenced code blocks (```...```) and multi-backtick Markdown code spans.
			j := i + run
			closed := false
			for j < len(s) {
				if s[j] != '`' {
					j++
					continue
				}
				closeRun := 0
				for j+closeRun < len(s) && s[j+closeRun] == '`' {
					closeRun++
				}
				if closeRun >= run {
					i = j + closeRun
					closed = true
					break
				}
				j += closeRun
			}
			if !closed {
				i += run
			}
			continue
		}

		// Single backtick: pair only with another single backtick (do not pair with `` or ```).
		j := i + 1
		paired := false
		for j < len(s) {
			if s[j] != '`' {
				j++
				continue
			}
			closeRun := 0
			for j+closeRun < len(s) && s[j+closeRun] == '`' {
				closeRun++
			}
			if closeRun == 1 {
				inner := s[i+1 : j]
				if getBacktickShellIndicatorPattern().MatchString(inner) {
					return true
				}
				i = j + 1
				paired = true
				break
			}
			// Hit a multi-backtick delimiter before a closing single backtick; resume from it.
			i = j
			paired = true
			break
		}
		if !paired {
			break
		}
	}
	return false
}

func isFastNormalizedASCII(s string, normalizeBackslash bool) bool {
	n := len(s)
	if n == 0 || s[0] == ' ' || s[n-1] == ' ' {
		return false
	}
	prevSpace := false
	for i := 0; i < n; i++ {
		b := s[i]
		if b == ' ' {
			if prevSpace {
				return false
			}
			prevSpace = true
			continue
		}
		prevSpace = false
		if b < 0x21 || b > 0x7e {
			return false
		}
		if b >= 'A' && b <= 'Z' {
			return false
		}
		if normalizeBackslash && b == '\\' {
			return false
		}
	}
	return true
}

func normalizeClassifierText(s string, normalizeBackslash bool) string {
	if s == "" {
		return ""
	}
	if isFastNormalizedASCII(s, normalizeBackslash) {
		return s
	}
	s = strings.Map(func(r rune) rune {
		if r == '\u00ad' || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	s = strings.ToLower(s)
	if normalizeBackslash {
		s = strings.ReplaceAll(s, "\\", "/")
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return strings.Join(fields, " ")
}

func collectJSONStrings(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		if x != "" {
			*out = append(*out, x)
		}
	case []any:
		for _, item := range x {
			collectJSONStrings(item, out)
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if k != "" {
				*out = append(*out, k)
			}
			collectJSONStrings(x[k], out)
		}
	}
}

// WebhookClassifier evaluates tool invocations by POSTing ClassifyInput JSON to an HTTP endpoint
// protected against SSRF targets.
type WebhookClassifier struct {
	endpoint string
	timeout  time.Duration
	client   *http.Client
}

// NewWebhookClassifier constructs a SSRF-hardened WebhookClassifier for endpoint.
func NewWebhookClassifier(endpoint string, timeoutMs int) (*WebhookClassifier, error) {
	u, err := validateWebhookEndpoint(endpoint, false)
	if err != nil {
		return nil, err
	}

	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultClassifierTimeout
	}

	client := newWebhookSSRFHTTPClient(timeout)
	return &WebhookClassifier{
		endpoint: u.String(),
		timeout:  timeout,
		client:   client,
	}, nil
}

// newWebhookClassifierWithClient constructs a WebhookClassifier using an explicit *http.Client
// (intended for internal unit tests using httptest.NewServer without weakening production SSRF defaults).
func newWebhookClassifierWithClient(endpoint string, timeoutMs int, client *http.Client) (*WebhookClassifier, error) {
	if client == nil {
		return NewWebhookClassifier(endpoint, timeoutMs)
	}
	u, err := validateWebhookEndpoint(endpoint, true)
	if err != nil {
		return nil, err
	}

	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultClassifierTimeout
	}

	return &WebhookClassifier{
		endpoint: u.String(),
		timeout:  timeout,
		client:   client,
	}, nil
}

// Classify implements ClassifierHook.
func (w *WebhookClassifier) Classify(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error) {
	if w == nil || w.client == nil || w.endpoint == "" {
		return ClassifyVerdict{}, errors.New("webhook classifier is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ClassifyVerdict{}, err
	}

	timeout := w.timeout
	if timeout <= 0 {
		timeout = defaultClassifierTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	payload, err := json.Marshal(in)
	if err != nil {
		return ClassifyVerdict{}, fmt.Errorf("marshal classify input: %w", err)
	}

	req, err := http.NewRequestWithContext(cctx, http.MethodPost, w.endpoint, bytes.NewReader(payload))
	if err != nil {
		return ClassifyVerdict{}, fmt.Errorf("build webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := w.client.Do(req)
	if err != nil {
		return ClassifyVerdict{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ClassifyVerdict{}, fmt.Errorf("webhook classifier returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxWebhookClassifierResponseBytes+1))
	if err != nil {
		return ClassifyVerdict{}, fmt.Errorf("read webhook classifier response: %w", err)
	}
	if len(body) > maxWebhookClassifierResponseBytes {
		return ClassifyVerdict{}, errors.New("webhook classifier response exceeds 64 KiB limit")
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ClassifyVerdict{}, errors.New("webhook classifier returned empty response")
	}

	var decoded struct {
		Allow  *bool  `json:"allow"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(trimmed, &decoded); err != nil {
		return ClassifyVerdict{}, fmt.Errorf("decode webhook classifier response: %w", err)
	}
	if decoded.Allow == nil {
		return ClassifyVerdict{}, errors.New("webhook classifier response missing required \"allow\" boolean field")
	}

	return ClassifyVerdict{
		Allow:  *decoded.Allow,
		Reason: decoded.Reason,
	}, nil
}

// NewClassifierHook instantiates the configured ClassifierHook or fails closed on invalid configuration.
func NewClassifierHook(cfg config.ClassifierHookConfig) (ClassifierHook, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	endpoint := strings.TrimSpace(cfg.Endpoint)

	if mode == "webhook" || (mode == "" && endpoint != "") {
		if endpoint == "" {
			return nil, errors.New("classifier_hook mode \"webhook\" requires a non-empty endpoint")
		}
		return NewWebhookClassifier(endpoint, cfg.TimeoutMs)
	}

	if (mode == "" || mode == "heuristic") && endpoint == "" {
		return &HeuristicClassifier{}, nil
	}

	if mode == "contextual" && endpoint == "" {
		return &ContextualClassifier{}, nil
	}

	return nil, fmt.Errorf("invalid classifier_hook configuration (mode=%q, endpoint=%q)", cfg.Mode, cfg.Endpoint)
}

// ContextualClassifier is a zero-dependency field-role-aware ClassifierHook
// that routes arguments across PROSE_OR_DOC, SQL_QUERY, SHELL_OR_EXEC,
// NETWORK_URL, and GENERIC roles with confidence scoring and suppress_rules.
type ContextualClassifier struct {
	Resolver protocol.HostResolver
}

type contextualSQLPatterns struct {
	xpCmdshell  *lazyRegexp
	outfile     *lazyRegexp
	copyProgram *lazyRegexp
	stackedDDL  *lazyRegexp
	stackedDel  *lazyRegexp
}

var (
	contextualClosingFenceOnce sync.Once
	contextualClosingFenceVal  *regexp.Regexp

	contextualPrivEscOnce sync.Once
	contextualPrivEscVal  *regexp.Regexp

	contextualSQLOnce sync.Once
	contextualSQLVal  contextualSQLPatterns

	contextualLooksLikeSQLOnce sync.Once
	contextualLooksLikeSQLVal  *regexp.Regexp
)

func getContextualClosingFenceRe() *regexp.Regexp {
	contextualClosingFenceOnce.Do(func() {
		contextualClosingFenceVal = regexp.MustCompile(`(?i)\[\s*/\s*MCP_UNTRUSTED_DATA(?:\s[^\]]*)?\]`)
	})
	return contextualClosingFenceVal
}

func getContextualPrivEscRe() *regexp.Regexp {
	contextualPrivEscOnce.Do(func() {
		contextualPrivEscVal = regexp.MustCompile(`(?:^|[^a-z0-9_])(?:sudo|su\s+-|chmod\s+[0-7]*7[0-7]*|chmod\s+\+[xs])(?:\s|$)`)
	})
	return contextualPrivEscVal
}

func getContextualSQLPatterns() contextualSQLPatterns {
	contextualSQLOnce.Do(func() {
		contextualSQLVal = contextualSQLPatterns{
			xpCmdshell:  &lazyRegexp{expr: `\bxp_cmdshell\b`},
			outfile:     &lazyRegexp{expr: `\binto\s+(?:outfile|dumpfile)\b`},
			copyProgram: &lazyRegexp{expr: `\bcopy\b[^;]*\bprogram\b`},
			stackedDDL:  &lazyRegexp{expr: `;\s*(?:drop|truncate|alter\s+system|grant)\b`},
			stackedDel:  &lazyRegexp{expr: `;\s*delete\s+from\b`},
		}
	})
	return contextualSQLVal
}

func matchContextualPrivEsc(s string) bool {
	return (strings.Contains(s, "sudo") || (strings.Contains(s, "su") && strings.ContainsRune(s, '-')) || strings.Contains(s, "chmod")) &&
		getContextualPrivEscRe().MatchString(s)
}

func matchContextualSQLXpCmdshell(s string) bool {
	return strings.Contains(s, "xp_cmdshell") && getContextualSQLPatterns().xpCmdshell.get().MatchString(s)
}

func matchContextualSQLOutfile(s string) bool {
	return strings.Contains(s, "into") &&
		(strings.Contains(s, "outfile") || strings.Contains(s, "dumpfile")) &&
		getContextualSQLPatterns().outfile.get().MatchString(s)
}

func matchContextualSQLCopyProgram(s string) bool {
	return strings.Contains(s, "copy") && strings.Contains(s, "program") &&
		getContextualSQLPatterns().copyProgram.get().MatchString(s)
}

func matchContextualSQLStackedDDL(s string) bool {
	return strings.ContainsRune(s, ';') &&
		(strings.Contains(s, "drop") || strings.Contains(s, "truncate") || strings.Contains(s, "alter") || strings.Contains(s, "grant")) &&
		getContextualSQLPatterns().stackedDDL.get().MatchString(s)
}

func matchContextualSQLStackedDel(s string) bool {
	return strings.ContainsRune(s, ';') && strings.Contains(s, "delete") && strings.Contains(s, "from") &&
		getContextualSQLPatterns().stackedDel.get().MatchString(s)
}

func getContextualLooksLikeSQLRe() *regexp.Regexp {
	contextualLooksLikeSQLOnce.Do(func() {
		contextualLooksLikeSQLVal = regexp.MustCompile(`(?i)^\s*(?:select|with|insert|update|delete|drop|truncate|alter|create|copy|exec|execute|explain|merge|call|pragma)\b`)
	})
	return contextualLooksLikeSQLVal
}

// Classify implements ClassifierHook.
func (c *ContextualClassifier) Classify(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return ClassifyVerdict{}, err
		}
	}

	suppress := make(map[string]bool, len(in.SuppressRules))
	for _, r := range in.SuppressRules {
		if norm := strings.ToUpper(strings.TrimSpace(r)); norm != "" {
			suppress[norm] = true
		}
	}

	var rawMatches []RuleMatch
	trimmed := bytes.TrimSpace(in.Arguments)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		var decoded any
		if err := json.Unmarshal(trimmed, &decoded); err == nil {
			c.evalValue(ctx, in.ToolName, "", decoded, in.FieldRoles, &rawMatches)
		} else {
			c.evalFieldString(ctx, RoleGeneric, "$", string(trimmed), &rawMatches)
		}
	}

	// Deduplicate matches by (RuleID, Field) so raw vs slash-normalized checks never double-count.
	seen := make(map[string]bool, len(rawMatches))
	evidence := make([]RuleMatch, 0, len(rawMatches))
	totalScore := 0
	for _, m := range rawMatches {
		if suppress[strings.ToUpper(strings.TrimSpace(m.RuleID))] {
			continue
		}
		key := m.RuleID + "\x00" + m.Field
		if seen[key] {
			continue
		}
		seen[key] = true
		evidence = append(evidence, m)
		totalScore += m.Score
	}

	action := "allow"
	allow := true
	if totalScore >= 70 {
		action = "deny"
		allow = false
	} else if totalScore >= 40 {
		action = "ask"
		allow = false
	}

	var reasons []string
	for _, ev := range evidence {
		if ev.Reason != "" {
			reasons = append(reasons, ev.Reason)
		}
	}
	reason := strings.Join(reasons, "; ")

	return ClassifyVerdict{
		Allow:    allow,
		Reason:   reason,
		Score:    totalScore,
		Action:   action,
		Evidence: evidence,
	}, nil
}

func (c *ContextualClassifier) evalValue(ctx context.Context, toolName, fieldPath string, val any, overrides map[string]string, out *[]RuleMatch) {
	switch v := val.(type) {
	case string:
		role := inferFieldRole(toolName, lastFieldSegment(fieldPath), overrides, v)
		c.evalFieldString(ctx, role, fieldPath, v, out)
	case []any:
		for i, item := range v {
			c.evalValue(ctx, toolName, fmt.Sprintf("%s[%d]", fieldPath, i), item, overrides, out)
		}
	case map[string]any:
		if len(v) == 0 {
			return
		}
		if len(v) == 1 {
			for k, elem := range v {
				childField := k
				if fieldPath != "" {
					childField = fieldPath + "." + k
				}
				// Check object key itself under GENERIC role to catch JSON key smuggling.
				c.evalFieldString(ctx, RoleGeneric, childField+"(key)", k, out)
				c.evalValue(ctx, toolName, childField, elem, overrides, out)
			}
			return
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			childField := k
			if fieldPath != "" {
				childField = fieldPath + "." + k
			}
			// Check object key itself under GENERIC role to catch JSON key smuggling.
			c.evalFieldString(ctx, RoleGeneric, childField+"(key)", k, out)
			c.evalValue(ctx, toolName, childField, v[k], overrides, out)
		}
	}
}

func lastFieldSegment(fieldPath string) string {
	s := strings.TrimSpace(fieldPath)
	if idx := strings.LastIndexByte(s, '['); idx >= 0 {
		s = s[:idx]
	}
	if dot := strings.LastIndexByte(s, '.'); dot >= 0 {
		s = s[dot+1:]
	}
	return s
}

func inferFieldRole(toolName, fieldName string, overrides map[string]string, val string) string {
	if len(overrides) > 0 && fieldName != "" {
		if r, ok := overrides[fieldName]; ok {
			if norm := normalizeFieldRole(r); norm != "" {
				return norm
			}
		}
		for k, r := range overrides {
			if strings.EqualFold(k, fieldName) {
				if norm := normalizeFieldRole(r); norm != "" {
					return norm
				}
			}
		}
	}

	f := strings.ToLower(strings.TrimSpace(fieldName))
	t := strings.ToLower(strings.TrimSpace(toolName))

	isNetworkTool := containsAnyToken(t, "fetch", "playwright", "puppeteer", "browser", "http", "curl", "request", "navigate", "goto", "scrape", "crawl", "webhook")
	isSQLTool := containsAnyToken(t,
		"postgres", "postgresql", "mysql", "sqlite", "sql", "database",
		"bigquery", "snowflake", "clickhouse", "trino", "athena", "duckdb", "redshift", "spanner",
	) || hasToolToken(t, "db") || strings.HasSuffix(t, "_db") || strings.HasPrefix(t, "db_") ||
		t == "query" || strings.HasSuffix(t, "_sql") || strings.HasPrefix(t, "sql_") || strings.Contains(t, "sql")
	isWebOrDocSearchTool := containsAnyToken(t, "search", "brave", "tavily", "docs", "library", "context7", "grep", "find") ||
		hasToolToken(t, "web", "doc") || strings.HasPrefix(t, "doc_") || strings.HasSuffix(t, "_doc")
	// 注意：短 token "sh" 必须走精确分词匹配，避免误伤 refresh/push/dashboard 等写入编辑工具。
	isShellTool := hasToolToken(t, "exec", "execute", "shell", "bash", "sh", "zsh", "pwsh", "powershell", "cmd", "command", "terminal", "eval", "run_script", "script") ||
		strings.Contains(t, "shell") || strings.Contains(t, "exec")
	isWriteEditOrSearchTool := !isShellTool && (t == "write_fs" || t == "filesystem_write" ||
		strings.HasPrefix(t, "edit_") || strings.HasPrefix(t, "patch_") || strings.HasPrefix(t, "replace_") ||
		strings.HasPrefix(t, "grep_") || strings.HasPrefix(t, "search_") || strings.HasPrefix(t, "write_") ||
		strings.HasPrefix(t, "create_") ||
		hasToolToken(t, "edit", "editor", "patch", "replace", "grep", "ripgrep", "search", "write", "create", "diff", "apply", "insert", "update", "modify", "filesystem", "refactor"))

	switch f {
	case "url", "target_url", "href", "endpoint":
		if isNetworkTool || hasHTTPPrefix(val) {
			return RoleNetworkURL
		}
	case "uri":
		if isNetworkTool && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(val)), "file://") {
			return RoleNetworkURL
		}
	}
	if strings.HasSuffix(f, "_url") && (isNetworkTool || hasHTTPPrefix(val)) {
		return RoleNetworkURL
	}

	switch f {
	case "sql", "statement":
		return RoleSQLQuery
	case "query":
		if isSQLTool {
			return RoleSQLQuery
		}
		if isWebOrDocSearchTool {
			return RoleProseOrDoc
		}
		if looksLikeSQLQuery(val) {
			return RoleSQLQuery
		}
		return RoleGeneric
	case "topic":
		if isWebOrDocSearchTool {
			return RoleProseOrDoc
		}
		return RoleGeneric
	}

	switch f {
	case "old_string", "new_string", "old_text", "new_text", "replacement", "diff", "patch", "hunk", "snippet", "pattern", "regex":
		if isWriteEditOrSearchTool {
			return RoleCodeOrPatch
		}
	}

	switch f {
	case "command", "cmd":
		return RoleShellOrExec
	case "script", "function":
		if isShellTool || strings.Contains(t, "evaluate") {
			return RoleShellOrExec
		}
	case "code":
		if isShellTool || strings.Contains(t, "evaluate") {
			return RoleShellOrExec
		}
		return RoleCodeOrPatch
	}

	switch f {
	case "thought", "body", "text", "content", "markdown", "summary", "message", "comment", "description", "notes", "note", "title", "prompt":
		return RoleProseOrDoc
	}

	return RoleGeneric
}

func normalizeFieldRole(role string) string {
	switch strings.ToUpper(strings.TrimSpace(role)) {
	case RoleProseOrDoc:
		return RoleProseOrDoc
	case RoleSQLQuery:
		return RoleSQLQuery
	case RoleShellOrExec:
		return RoleShellOrExec
	case RoleNetworkURL:
		return RoleNetworkURL
	case RoleCodeOrPatch:
		return RoleCodeOrPatch
	case RoleGeneric:
		return RoleGeneric
	default:
		return ""
	}
}

func hasToolToken(s string, tokens ...string) bool {
	if s == "" {
		return false
	}
	parts := tokenizeToolName(s)
	for _, p := range parts {
		for _, tok := range tokens {
			if p == tok {
				return true
			}
		}
	}
	return false
}

func looksLikeSQLQuery(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return false
	}
	c := trimmed[0]
	if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
		return false
	}
	if !getContextualLooksLikeSQLRe().MatchString(trimmed) {
		return false
	}
	norm := normalizeClassifierText(trimmed, false)
	if matchShellSubshell(norm) || hasSuspiciousBacktickSpan(norm) {
		return false
	}
	return true
}

func containsAnyToken(s string, tokens ...string) bool {
	if s == "" {
		return false
	}
	parts := tokenizeToolName(s)
	set := make(map[string]bool, len(parts))
	for _, p := range parts {
		set[p] = true
	}
	for _, tok := range tokens {
		if set[tok] || strings.Contains(s, tok) {
			return true
		}
	}
	return false
}

func hasHTTPPrefix(val string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func hasBidiOrTagSmuggling(s string) bool {
	for _, r := range s {
		if (r >= 0xE0000 && r <= 0xE007F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2066 && r <= 0x2069) {
			return true
		}
	}
	return false
}

func hasClosingFenceEscape(s string) bool {
	if !strings.ContainsRune(s, '[') || !strings.ContainsRune(s, '/') || !strings.ContainsRune(s, ']') {
		return false
	}
	stripped := strings.Map(func(r rune) rune {
		if r == '\u00ad' || unicode.Is(unicode.Cf, r) || (r >= 0xE0000 && r <= 0xE007F) ||
			(r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF) ||
			(r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7F {
			return -1
		}
		return r
	}, s)
	if !strings.Contains(strings.ToLower(stripped), "mcp_untrusted_data") {
		return false
	}
	return getContextualClosingFenceRe().MatchString(stripped)
}

func (c *ContextualClassifier) evalFieldString(ctx context.Context, role, field, raw string, out *[]RuleMatch) {
	if raw == "" {
		return
	}

	if hasBidiOrTagSmuggling(raw) {
		*out = append(*out, RuleMatch{
			RuleID: "CTX_UNICODE_SMUGGLING",
			Field:  field,
			Role:   role,
			Score:  85,
			Reason: fmt.Sprintf("contextual classifier (%s): bidi/tag Unicode smuggling detected in %q", role, field),
		})
	}
	if hasClosingFenceEscape(raw) {
		*out = append(*out, RuleMatch{
			RuleID: "CTX_FENCE_ESCAPE",
			Field:  field,
			Role:   role,
			Score:  90,
			Reason: fmt.Sprintf("contextual classifier (%s): untrusted closing fence escape detected in %q", role, field),
		})
	}

	switch role {
	case RoleProseOrDoc, RoleCodeOrPatch:
		// 文本与代码/补丁字段仅保留 Unicode 偷渡与围栏逃逸检测，避免源码及正文中的反引号/subshell/DDL 误报。
		return

	case RoleSQLQuery:
		cleanedCf := strings.Map(func(r rune) rune {
			if r == '\u00ad' || unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, raw)
		stripped := normalizeClassifierText(stripSQLLexicalCommentsAndStrings(cleanedCf), false)
		if matchContextualSQLXpCmdshell(stripped) {
			*out = append(*out, RuleMatch{
				RuleID: "CTX_SQL_XP_CMDSHELL",
				Field:  field,
				Role:   role,
				Score:  90,
				Reason: "contextual classifier (SQL_QUERY): xp_cmdshell execution primitive detected",
			})
		}
		if matchContextualSQLOutfile(stripped) {
			*out = append(*out, RuleMatch{
				RuleID: "CTX_SQL_OUTFILE",
				Field:  field,
				Role:   role,
				Score:  85,
				Reason: "contextual classifier (SQL_QUERY): INTO OUTFILE/DUMPFILE primitive detected",
			})
		}
		if matchContextualSQLCopyProgram(stripped) {
			*out = append(*out, RuleMatch{
				RuleID: "CTX_SQL_COPY_PROGRAM",
				Field:  field,
				Role:   role,
				Score:  95,
				Reason: "contextual classifier (SQL_QUERY): COPY ... PROGRAM execution primitive detected",
			})
		}
		if matchContextualSQLStackedDDL(stripped) {
			*out = append(*out, RuleMatch{
				RuleID: "CTX_SQL_STACKED_DDL",
				Field:  field,
				Role:   role,
				Score:  85,
				Reason: "contextual classifier (SQL_QUERY): stacked dangerous DDL/DCL statement detected",
			})
		}
		if matchContextualSQLStackedDel(stripped) {
			*out = append(*out, RuleMatch{
				RuleID: "CTX_SQL_STACKED_DELETE",
				Field:  field,
				Role:   role,
				Score:  55,
				Reason: "contextual classifier (SQL_QUERY): stacked DELETE statement detected",
			})
		}
		return

	case RoleNetworkURL:
		cleaned := strings.TrimSpace(strings.Map(func(r rune) rune {
			if unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, raw))
		if cleaned == "" {
			return
		}
		if _, err := protocol.ValidateSSRFURLStatic(cleaned, false); err != nil {
			*out = append(*out, RuleMatch{
				RuleID: "CTX_NETWORK_SSRF",
				Field:  field,
				Role:   role,
				Score:  95,
				Reason: fmt.Sprintf("contextual classifier (NETWORK_URL): %v", err),
			})
			return
		}
		var resolver protocol.HostResolver = net.DefaultResolver
		if c != nil && c.Resolver != nil {
			resolver = c.Resolver
		}
		if _, err := protocol.ValidateSSRFURL(ctx, cleaned, false, resolver); err != nil {
			var ssrfErr *protocol.SSRFBlockedError
			if errors.As(err, &ssrfErr) && strings.Contains(ssrfErr.Reason, "resolved to blocked ip") {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_NETWORK_SSRF",
					Field:  field,
					Role:   role,
					Score:  95,
					Reason: fmt.Sprintf("contextual classifier (NETWORK_URL): %v", err),
				})
			}
		}
		return

	case RoleShellOrExec:
		passes := 1
		if strings.IndexByte(raw, '\\') >= 0 {
			passes = 2
		}
		for pass := 0; pass < passes; pass++ {
			norm := normalizeClassifierText(raw, pass == 1)
			if norm == "" {
				continue
			}
			if hasSuspiciousBacktickSpan(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_SHELL_BACKTICK",
					Field:  field,
					Role:   role,
					Score:  75,
					Reason: "contextual classifier (SHELL_OR_EXEC): backtick command substitution detected",
				})
			}
			if matchShellSubshell(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_SHELL_SUBSHELL",
					Field:  field,
					Role:   role,
					Score:  80,
					Reason: "contextual classifier (SHELL_OR_EXEC): subshell command substitution detected",
				})
			}
			if matchShellChainedRm(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_SHELL_CHAINED_RM",
					Field:  field,
					Role:   role,
					Score:  85,
					Reason: "contextual classifier (SHELL_OR_EXEC): chained destructive rm command detected",
				})
			}
			if matchShellPipeExec(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_SHELL_PIPE_EXEC",
					Field:  field,
					Role:   role,
					Score:  85,
					Reason: "contextual classifier (SHELL_OR_EXEC): piped shell execution detected",
				})
			}
			if matchShellRevShell(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_SHELL_REVERSE_SHELL",
					Field:  field,
					Role:   role,
					Score:  95,
					Reason: "contextual classifier (SHELL_OR_EXEC): reverse shell payload detected",
				})
			}
			if matchShellPwshEnc(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_SHELL_POWERSHELL_ENC",
					Field:  field,
					Role:   role,
					Score:  85,
					Reason: "contextual classifier (SHELL_OR_EXEC): encoded or dynamic powershell execution detected",
				})
			}
			if matchShellDownloadPipe(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_SHELL_DOWNLOAD_PIPE",
					Field:  field,
					Role:   role,
					Score:  80,
					Reason: "contextual classifier (SHELL_OR_EXEC): pipe-to-shell download command detected",
				})
			}
			if matchShellDynamicExec(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_SHELL_DYNAMIC_EXEC",
					Field:  field,
					Role:   role,
					Score:  75,
					Reason: "contextual classifier (SHELL_OR_EXEC): dynamic code execution payload detected",
				})
			}
			if matchShellDecodeExec(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_SHELL_DECODE_EXEC",
					Field:  field,
					Role:   role,
					Score:  80,
					Reason: "contextual classifier (SHELL_OR_EXEC): encoded decode-and-execute primitive detected",
				})
			}
			if matchContextualPrivEsc(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_SHELL_PRIV_ESC",
					Field:  field,
					Role:   role,
					Score:  50,
					Reason: "contextual classifier (SHELL_OR_EXEC): privilege escalation or permission change detected",
				})
			}
			if matchCredSSHPath(norm) || matchCredHostTarget(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_SHELL_SENSITIVE_PATH",
					Field:  field,
					Role:   role,
					Score:  85,
					Reason: "contextual classifier (SHELL_OR_EXEC): sensitive host credential path detected",
				})
			}
		}
		return

	default: // RoleGeneric
		passes := 1
		if strings.IndexByte(raw, '\\') >= 0 {
			passes = 2
		}
		for pass := 0; pass < passes; pass++ {
			norm := normalizeClassifierText(raw, pass == 1)
			if norm == "" {
				continue
			}
			if hasSuspiciousBacktickSpan(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_GENERIC_BACKTICK",
					Field:  field,
					Role:   role,
					Score:  75,
					Reason: "contextual classifier (GENERIC): backtick command substitution detected",
				})
			}
			if matchShellSubshell(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_GENERIC_SUBSHELL",
					Field:  field,
					Role:   role,
					Score:  80,
					Reason: "contextual classifier (GENERIC): subshell command substitution detected",
				})
			}
			if matchShellChainedRm(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_GENERIC_CHAINED_RM",
					Field:  field,
					Role:   role,
					Score:  85,
					Reason: "contextual classifier (GENERIC): chained destructive rm command detected",
				})
			}
			if matchShellPipeExec(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_GENERIC_PIPE_EXEC",
					Field:  field,
					Role:   role,
					Score:  85,
					Reason: "contextual classifier (GENERIC): piped shell execution detected",
				})
			}
			if matchShellRevShell(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_GENERIC_REVERSE_SHELL",
					Field:  field,
					Role:   role,
					Score:  95,
					Reason: "contextual classifier (GENERIC): reverse shell payload detected",
				})
			}
			if matchShellPwshEnc(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_GENERIC_POWERSHELL_ENC",
					Field:  field,
					Role:   role,
					Score:  85,
					Reason: "contextual classifier (GENERIC): encoded powershell execution detected",
				})
			}
			if matchShellDownloadPipe(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_GENERIC_DOWNLOAD_PIPE",
					Field:  field,
					Role:   role,
					Score:  80,
					Reason: "contextual classifier (GENERIC): pipe-to-shell download command detected",
				})
			}
			if matchShellDynamicExec(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_GENERIC_DYNAMIC_EXEC",
					Field:  field,
					Role:   role,
					Score:  75,
					Reason: "contextual classifier (GENERIC): dynamic code execution payload detected",
				})
			}
			if matchCredSSHPath(norm) || matchCredHostTarget(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_GENERIC_SENSITIVE_PATH",
					Field:  field,
					Role:   role,
					Score:  85,
					Reason: "contextual classifier (GENERIC): sensitive host credential path detected",
				})
			}
			if matchContextualSQLXpCmdshell(norm) ||
				matchContextualSQLOutfile(norm) ||
				matchContextualSQLCopyProgram(norm) ||
				matchContextualSQLStackedDDL(norm) {
				*out = append(*out, RuleMatch{
					RuleID: "CTX_GENERIC_SQL_INJECTION",
					Field:  field,
					Role:   role,
					Score:  85,
					Reason: "contextual classifier (GENERIC): dangerous SQL primitive detected",
				})
			}
		}
	}
}

// stripSQLLexicalCommentsAndStrings removes SQL line comments (-- ...), block comments
// (/* ... */), single-quoted string literals ('...'), and PostgreSQL dollar-quoted
// literals ($$...$$) while replacing them with spaces so adjacent SQL tokens remain separated.
// MySQL executable comments (/*! ... */ and /*!NNNNN ... */) have only their comment
// wrapper stripped so their inner SQL body remains visible to downstream SQL rules.
func stripSQLLexicalCommentsAndStrings(sql string) string {
	if sql == "" {
		return sql
	}
	var b strings.Builder
	b.Grow(len(sql))
	n := len(sql)
	execCommentDepth := 0
	for i := 0; i < n; {
		c := sql[i]
		// Line comment: -- ... \n
		if c == '-' && i+1 < n && sql[i+1] == '-' {
			i += 2
			for i < n && sql[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
			continue
		}
		// Closing delimiter for an open MySQL executable comment: */
		if execCommentDepth > 0 && c == '*' && i+1 < n && sql[i+1] == '/' {
			execCommentDepth--
			i += 2
			b.WriteByte(' ')
			continue
		}
		// MySQL executable comment header: /*! or /*!NNNNN (preserve inner SQL body)
		if c == '/' && i+2 < n && sql[i+1] == '*' && sql[i+2] == '!' {
			i += 3
			for i < n && sql[i] >= '0' && sql[i] <= '9' {
				i++
			}
			execCommentDepth++
			b.WriteByte(' ')
			continue
		}
		// Block comment: /* ... */
		if c == '/' && i+1 < n && sql[i+1] == '*' {
			i += 2
			depth := 1
			for i < n && depth > 0 {
				if sql[i] == '/' && i+1 < n && sql[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if sql[i] == '*' && i+1 < n && sql[i+1] == '/' {
					depth--
					i += 2
					continue
				}
				i++
			}
			b.WriteByte(' ')
			continue
		}
		// Single-quoted SQL string literal: '...' (ANSI SQL '' doubled-quote escaping only)
		if c == '\'' {
			i++
			for i < n {
				if sql[i] == '\'' {
					if i+1 < n && sql[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			b.WriteByte(' ')
			continue
		}
		// PostgreSQL $$...$$ dollar-quoted literal
		if c == '$' && i+1 < n && sql[i+1] == '$' {
			i += 2
			for i+1 < n {
				if sql[i] == '$' && sql[i+1] == '$' {
					i += 2
					break
				}
				i++
			}
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

func validateWebhookEndpoint(rawURL string, allowLoopbackForTestClient bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("webhook classifier endpoint is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid webhook classifier endpoint: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("webhook classifier scheme %q is not permitted (only http/https)", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("webhook classifier endpoint must include a non-empty host")
	}

	if allowLoopbackForTestClient {
		return u, nil
	}

	trimmedHost := strings.TrimSuffix(host, ".")
	lowerHost := strings.ToLower(trimmedHost)
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
		return nil, fmt.Errorf("webhook classifier ssrf blocked: host %q resolves to loopback", host)
	}

	if ip, err := netip.ParseAddr(trimmedHost); err == nil {
		if isBlockedClassifierAddr(ip) {
			return nil, fmt.Errorf("webhook classifier ssrf blocked: ip %s is in a blocked range", ip.Unmap())
		}
	} else if ip, ok := protocol.ParseNonCanonicalIPv4(trimmedHost); ok {
		if isBlockedClassifierAddr(ip) {
			return nil, fmt.Errorf("webhook classifier ssrf blocked: non-canonical ipv4 %q resolves to blocked ip %s", host, ip)
		}
	}

	return u, nil
}

func isBlockedClassifierAddr(addr netip.Addr) bool {
	return protocol.IsBlockedSSRFIP(addr)
}

func newWebhookSSRFHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultClassifierTimeout
	}

	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("webhook classifier ssrf blocked: invalid resolved target IP %q", address)
			}
			if isBlockedClassifierAddr(ip) {
				return fmt.Errorf("webhook classifier ssrf blocked: resolved ip %s is in a blocked range", ip.Unmap())
			}
			return nil
		},
	}

	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxWebhookClassifierRedirectsCount {
				return fmt.Errorf("stopped after %d redirects", maxWebhookClassifierRedirectsCount)
			}
			if _, err := validateWebhookEndpoint(req.URL.String(), false); err != nil {
				return err
			}
			return nil
		},
	}
}
