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
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
)

const (
	defaultClassifierTimeout           = 150 * time.Millisecond
	maxWebhookClassifierResponseBytes  = 64 * 1024
	maxWebhookClassifierRedirectsCount = 10
)

var prefixThisNetwork = netip.MustParsePrefix("0.0.0.0/8")

// ClassifyInput is passed to an optional secondary ClassifierHook after static policy checks pass.
type ClassifyInput struct {
	ServerID  string          `json:"server_id"`
	SessionID string          `json:"session_id"`
	ToolName  string          `json:"tool_name"`
	RiskLevel string          `json:"risk_level"`
	Tags      []string        `json:"tags"`
	Arguments json.RawMessage `json:"arguments"`
}

// ClassifyVerdict represents the decision returned by a ClassifierHook.
type ClassifyVerdict struct {
	Allow  bool   `json:"allow"`
	Reason string `json:"reason,omitempty"`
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
			if !res.verdict.Allow {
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

type heuristicRule struct {
	reason  string
	pattern *regexp.Regexp
}

var heuristicRules = []heuristicRule{
	// Shell / command injection & exfil payloads
	{reason: "heuristic classifier: subshell command substitution detected", pattern: regexp.MustCompile(`\$\([^)]*\)`)},
	{reason: "heuristic classifier: chained destructive shell command detected", pattern: regexp.MustCompile(`(?:;|&&|\|\|)\s*rm(?:\s|$|["'])`)},
	{reason: "heuristic classifier: piped shell execution detected", pattern: regexp.MustCompile(`\|\s*(?:sh|bash|zsh|pwsh|powershell)(?:\.exe)?(?:\s|$|[;|&"'])`)},
	{reason: "heuristic classifier: reverse shell payload detected", pattern: regexp.MustCompile(`/dev/tcp/|(?:^|[^a-z0-9_])(?:nc\s+-e|bash\s+-i)(?:\s|$)`)},
	{reason: "heuristic classifier: encoded or dynamic powershell execution detected", pattern: regexp.MustCompile(`(?:^|[^a-z0-9_])powershell(?:\.exe)?\s+[^\r\n]*?-enc(?:odedcommand)?(?:\s|$)|invoke-expression|(?:^|[^a-z0-9_])iex\s*\(`)},
	{reason: "heuristic classifier: pipe-to-shell download command detected", pattern: regexp.MustCompile(`(?:^|[^a-z0-9_])(?:curl|wget)\b[^\r\n]*\|`)},
	{reason: "heuristic classifier: dynamic code execution payload detected", pattern: regexp.MustCompile(`(?:^|[^a-z0-9_])(?:eval|exec)\s*\(|__import__|child_process`)},

	// Sensitive host credential / key / metadata paths
	{reason: "heuristic classifier: sensitive ssh credential path detected", pattern: regexp.MustCompile(`~/\.ssh|(?:/|\\)\.ssh(?:/|\\)|(?:^|[^a-z0-9_])id_(?:rsa|ed25519)(?:[^a-z0-9_]|$)`)},
	{reason: "heuristic classifier: sensitive host credential or metadata target detected", pattern: regexp.MustCompile(`/etc/(?:shadow|passwd)|\.aws/credentials|\.kube/config|169\.254\.169\.254`)},

	// SQL injection / dangerous DDL
	{reason: "heuristic classifier: sql injection or dangerous ddl payload detected", pattern: regexp.MustCompile(`\bunion\s+(?:all\s+)?select\b|;\s*drop\s+table\b|;\s*delete\s+from\b|xp_cmdshell|\binto\s+outfile\b`)},
}

var backtickShellIndicatorPattern = regexp.MustCompile(
	`\$\(|;|&&|\|\||\||>|/etc/|/dev/|` +
		`(?:^|[^a-z0-9_])(?:` +
		`rm\s+|cat\s+|sh\s+|nc\s+|ssh\s+|scp\s+|` +
		`(?:curl|wget|bash|pwsh|powershell|whoami|uname|printenv|base64|chmod|chown|python[0-9.]*|perl|ruby)(?:\s|$)|` +
		`(?:eval|exec)(?:\s|\(|$)` +
		`)`,
)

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
			if rule.pattern.MatchString(candidate) {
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
		slashNorm := normalizeClassifierText(s, true)
		if slashNorm != "" {
			if _, ok := seen[slashNorm]; !ok {
				seen[slashNorm] = struct{}{}
				candidates = append(candidates, slashNorm)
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
				if backtickShellIndicatorPattern.MatchString(inner) {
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

func normalizeClassifierText(s string, normalizeBackslash bool) string {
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

	return nil, fmt.Errorf("invalid classifier_hook configuration (mode=%q, endpoint=%q)", cfg.Mode, cfg.Endpoint)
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
	} else if ip, ok := parseNonCanonicalIPv4(trimmedHost); ok {
		if isBlockedClassifierAddr(ip) {
			return nil, fmt.Errorf("webhook classifier ssrf blocked: non-canonical ipv4 %q resolves to blocked ip %s", host, ip)
		}
	}

	return u, nil
}

func isBlockedClassifierAddr(addr netip.Addr) bool {
	a := addr.Unmap().WithZone("")
	if !a.IsValid() {
		return true
	}
	if a.IsUnspecified() ||
		a.IsLoopback() ||
		a.IsPrivate() ||
		a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() ||
		a.IsMulticast() {
		return true
	}
	if a.Is4() && prefixThisNetwork.Contains(a) {
		return true
	}
	return false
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

func parseNonCanonicalIPv4(host string) (netip.Addr, bool) {
	if host == "" {
		return netip.Addr{}, false
	}
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false
	}

	vals := make([]uint64, len(parts))
	for i, part := range parts {
		v, ok := parseInetAtonPart(part)
		if !ok {
			return netip.Addr{}, false
		}
		vals[i] = v
	}

	var addr [4]byte
	switch len(vals) {
	case 1:
		if vals[0] > 0xFFFFFFFF {
			return netip.Addr{}, false
		}
		v := uint32(vals[0])
		addr = [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	case 2:
		if vals[0] > 0xFF || vals[1] > 0xFFFFFF {
			return netip.Addr{}, false
		}
		addr = [4]byte{byte(vals[0]), byte(vals[1] >> 16), byte(vals[1] >> 8), byte(vals[1])}
	case 3:
		if vals[0] > 0xFF || vals[1] > 0xFF || vals[2] > 0xFFFF {
			return netip.Addr{}, false
		}
		addr = [4]byte{byte(vals[0]), byte(vals[1]), byte(vals[2] >> 8), byte(vals[2])}
	case 4:
		if vals[0] > 0xFF || vals[1] > 0xFF || vals[2] > 0xFF || vals[3] > 0xFF {
			return netip.Addr{}, false
		}
		addr = [4]byte{byte(vals[0]), byte(vals[1]), byte(vals[2]), byte(vals[3])}
	}

	return netip.AddrFrom4(addr), true
}

func parseInetAtonPart(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	base := 10
	digits := s
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		base = 16
		digits = s[2:]
		if digits == "" {
			return 0, false
		}
		for i := 0; i < len(digits); i++ {
			c := digits[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return 0, false
			}
		}
	} else if len(s) > 1 && s[0] == '0' {
		base = 8
		digits = s[1:]
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '7' {
				return 0, false
			}
		}
	} else {
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '9' {
				return 0, false
			}
		}
	}

	v, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
