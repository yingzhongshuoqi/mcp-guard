package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

// SSRFBlockedError indicates an upstream URL or resolved target IP was blocked
// by the anti-SSRF guard (-32017 ERR_SSRF_BLOCKED).
type SSRFBlockedError struct {
	Target string
	Reason string
}

// Error implements error.
func (e *SSRFBlockedError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Target != "" {
		return fmt.Sprintf("ssrf blocked (%s): %s", e.Target, e.Reason)
	}
	return fmt.Sprintf("ssrf blocked: %s", e.Reason)
}

// ErrorCode returns protocol.ErrSSRFBlocked (-32017).
func (e *SSRFBlockedError) ErrorCode() int {
	return protocol.ErrSSRFBlocked
}

// Unwrap allows protocol.AsProtocolError to extract a -32017 ProtocolError.
func (e *SSRFBlockedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return &protocol.ProtocolError{
		Code:    protocol.ErrSSRFBlocked,
		Message: e.Error(),
	}
}

// IsSSRFError reports whether err or any wrapped error is an *SSRFBlockedError
// or a -32017 ProtocolError.
func IsSSRFError(err error) bool {
	if err == nil {
		return false
	}
	var ssrfErr *SSRFBlockedError
	if errors.As(err, &ssrfErr) && ssrfErr != nil {
		return true
	}
	if pe, ok := protocol.AsProtocolError(err); ok && pe.Code == protocol.ErrSSRFBlocked {
		return true
	}
	return false
}

func wrapProtocolSSRFError(rawURL string, err error) error {
	if err == nil {
		return nil
	}
	var protoSSRF *protocol.SSRFBlockedError
	if errors.As(err, &protoSSRF) && protoSSRF != nil {
		return &SSRFBlockedError{
			Target: protoSSRF.Target,
			Reason: protoSSRF.Reason,
		}
	}
	return &SSRFBlockedError{
		Target: rawURL,
		Reason: err.Error(),
	}
}

// IsBlockedAddr checks whether addr (after Unmap of IPv4-mapped IPv6) falls into
// any restricted SSRF range enforced by protocol.IsBlockedSSRFIP.
func IsBlockedAddr(addr netip.Addr) bool {
	return protocol.IsBlockedSSRFIP(addr)
}

// IsBlockedNetIP checks whether ip falls into any restricted SSRF range enforced
// by protocol.IsBlockedSSRFNetIP.
func IsBlockedNetIP(ip net.IP) bool {
	return protocol.IsBlockedSSRFNetIP(ip)
}

// ValidateUpstreamURL validates scheme (http/https only), non-empty host, and
// blocks localhost, literal IPv4/IPv6, reserved CIDRs (CGNAT/NAT64/Benchmarking),
// and inet_aton-style non-canonical IPv4 literals before dialing when allowPrivate is false.
func ValidateUpstreamURL(rawURL string, allowPrivate bool) (*url.URL, error) {
	return ValidateUpstreamURLWithOptions(rawURL, protocol.SSRFOptions{AllowPrivate: allowPrivate})
}

// ValidateUpstreamURLWithOptions validates upstream URL under fine-grained SSRFOptions
// (AllowPrivate, AllowedCIDRs, AllowedHosts) while protecting cloud metadata endpoints.
func ValidateUpstreamURLWithOptions(rawURL string, opts protocol.SSRFOptions) (*url.URL, error) {
	if err := protocol.ValidateSSRFURLStaticWithOptions(rawURL, opts); err != nil {
		return nil, wrapProtocolSSRFError(rawURL, err)
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, wrapProtocolSSRFError(rawURL, err)
	}
	return u, nil
}

// ValidateToolArgURL validates a tool argument URL against SSRF rules including
// reserved CIDRs and DNS resolution when allowPrivate is false.
func ValidateToolArgURL(ctx context.Context, rawURL string, allowPrivate bool) error {
	return ValidateToolArgURLWithOptions(ctx, rawURL, protocol.SSRFOptions{AllowPrivate: allowPrivate})
}

// ValidateToolArgURLWithOptions validates a tool argument URL against fine-grained SSRFOptions.
func ValidateToolArgURLWithOptions(ctx context.Context, rawURL string, opts protocol.SSRFOptions) error {
	_, err := protocol.ValidateSSRFURLWithOptions(ctx, rawURL, opts)
	if err != nil {
		return wrapProtocolSSRFError(rawURL, err)
	}
	return nil
}

// SSRFOptionsFromServer converts ServerConfig upstream SSRF settings into protocol.SSRFOptions.
func SSRFOptionsFromServer(allowPrivate bool, rawCIDRs, rawHosts []string) (protocol.SSRFOptions, error) {
	opts := protocol.SSRFOptions{
		AllowPrivate: allowPrivate,
	}
	if len(rawCIDRs) > 0 {
		prefixes := make([]netip.Prefix, 0, len(rawCIDRs))
		for _, raw := range rawCIDRs {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			p, err := netip.ParsePrefix(trimmed)
			if err != nil {
				return protocol.SSRFOptions{}, &SSRFBlockedError{
					Target: trimmed,
					Reason: fmt.Sprintf("invalid allowed_upstream_cidrs prefix %q: %v", trimmed, err),
				}
			}
			prefixes = append(prefixes, p)
		}
		opts.AllowedCIDRs = prefixes
	}
	if len(rawHosts) > 0 {
		hosts := make([]string, 0, len(rawHosts))
		for _, raw := range rawHosts {
			if trimmed := strings.TrimSpace(raw); trimmed != "" {
				hosts = append(hosts, trimmed)
			}
		}
		opts.AllowedHosts = hosts
	}
	return opts, nil
}

const (
	defaultSSRFMaxRedirects = 3
	maxSSRFMaxRedirects     = 5
)

// SSRFClientOptions configures anti-SSRF HTTP client construction.
type SSRFClientOptions struct {
	AllowPrivate                    bool
	AllowedCIDRs                    []netip.Prefix
	AllowedHosts                    []string
	AllowRedirects                  bool
	MaxRedirects                    int
	Timeout                         time.Duration
	DialTimeout                     time.Duration
	TLSHandshakeTimeout             time.Duration
	ResponseHeaderTimeout           time.Duration
	DisableClientTimeout            bool
	Resolver                        protocol.HostResolver
	StripHeadersOnCrossHostRedirect []string
}

// NewSSRFHTTPClient constructs an *http.Client that enforces post-DNS, pre-connect
// IP validation via net.Dialer.Control (stripping IPv4-mapped IPv6 via Unmap)
// and rejects HTTP redirects by default when allowPrivate is false.
func NewSSRFHTTPClient(allowPrivate bool, timeout time.Duration) *http.Client {
	return NewSSRFHTTPClientWithOptions(SSRFClientOptions{
		AllowPrivate: allowPrivate,
		Timeout:      timeout,
	})
}

// NewSSRFHTTPClientWithOptions constructs an *http.Client enforcing post-DNS,
// pre-connect IP validation and SSRF redirect policy configured by opts.
func NewSSRFHTTPClientWithOptions(opts SSRFClientOptions) *http.Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = timeout
	}
	tlsTimeout := opts.TLSHandshakeTimeout
	if tlsTimeout <= 0 {
		tlsTimeout = timeout
	}
	respHeaderTimeout := opts.ResponseHeaderTimeout
	if respHeaderTimeout <= 0 {
		respHeaderTimeout = timeout
	}
	clientTimeout := timeout
	if opts.DisableClientTimeout {
		clientTimeout = 0
	}

	ssrfOpts := protocol.SSRFOptions{
		AllowPrivate: opts.AllowPrivate,
		AllowedCIDRs: append([]netip.Prefix(nil), opts.AllowedCIDRs...),
		AllowedHosts: append([]string(nil), opts.AllowedHosts...),
	}

	isAllowedHostName := func(host string) bool {
		norm := strings.ToLower(strings.TrimRight(strings.TrimSpace(host), "."))
		if norm == "" || len(ssrfOpts.AllowedHosts) == 0 {
			return false
		}
		for _, h := range ssrfOpts.AllowedHosts {
			allowed := strings.ToLower(strings.TrimRight(strings.TrimSpace(h), "."))
			if allowed != "" && !strings.Contains(allowed, "*") && allowed == norm {
				return true
			}
		}
		return false
	}

	newDialer := func(effectiveOpts protocol.SSRFOptions) *net.Dialer {
		return &net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
			Control: func(network, address string, c syscall.RawConn) error {
				host, _, err := net.SplitHostPort(address)
				if err != nil {
					host = address
				}
				ip, err := netip.ParseAddr(host)
				if err != nil {
					return &SSRFBlockedError{
						Target: address,
						Reason: "invalid resolved target IP",
					}
				}
				if protocol.IsBlockedSSRFIPWithOptions(ip, effectiveOpts) {
					return &SSRFBlockedError{
						Target: address,
						Reason: fmt.Sprintf("resolved ip %s is in a blocked range", ip.Unmap()),
					}
				}
				return nil
			},
		}
	}

	baseDialer := newDialer(ssrfOpts)
	dialContextFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return baseDialer.DialContext(ctx, network, addr)
		}
		cleanHost := strings.TrimRight(strings.TrimSpace(host), ".")
		effectiveOpts := ssrfOpts
		if isAllowedHostName(cleanHost) {
			effectiveOpts.AllowPrivate = true
		}
		dialer := baseDialer
		if effectiveOpts.AllowPrivate != ssrfOpts.AllowPrivate {
			dialer = newDialer(effectiveOpts)
		}

		// 若配置了自定义 Resolver 或命中了 AllowedHosts，先完成解析与 SSRF 校验并直连已验证 IP（防 DNS 重绑定与元数据绕过）。
		ipHost := cleanHost
		if pct := strings.IndexByte(ipHost, '%'); pct >= 0 {
			ipHost = ipHost[:pct]
		}
		if ip, parseErr := netip.ParseAddr(ipHost); parseErr == nil {
			if protocol.IsBlockedSSRFIPWithOptions(ip, effectiveOpts) {
				return nil, &SSRFBlockedError{
					Target: addr,
					Reason: fmt.Sprintf("resolved ip %s is in a blocked range", ip.Unmap()),
				}
			}
			return dialer.DialContext(ctx, network, addr)
		}

		if opts.Resolver != nil || isAllowedHostName(cleanHost) {
			res := opts.Resolver
			if res == nil {
				res = net.DefaultResolver
			}
			addrs, lerr := res.LookupNetIP(ctx, "ip", cleanHost)
			if lerr != nil {
				return nil, &SSRFBlockedError{
					Target: addr,
					Reason: fmt.Sprintf("dns lookup failed for %q: %v", cleanHost, lerr),
				}
			}
			if len(addrs) == 0 {
				return nil, &SSRFBlockedError{
					Target: addr,
					Reason: fmt.Sprintf("dns lookup returned no addresses for %q", cleanHost),
				}
			}
			var lastErr error
			for _, a := range addrs {
				if protocol.IsBlockedSSRFIPWithOptions(a, effectiveOpts) {
					return nil, &SSRFBlockedError{
						Target: addr,
						Reason: fmt.Sprintf("host %q resolved to blocked ip %s", cleanHost, a.Unmap()),
					}
				}
			}
			for _, a := range addrs {
				target := net.JoinHostPort(a.Unmap().String(), port)
				conn, derr := dialer.DialContext(ctx, network, target)
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			if lastErr != nil {
				return nil, lastErr
			}
		}

		return dialer.DialContext(ctx, network, addr)
	}

	transport := &http.Transport{
		DialContext:           dialContextFn,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   128,
		MaxConnsPerHost:       0,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: respHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	maxRedir := opts.MaxRedirects
	if maxRedir <= 0 {
		maxRedir = defaultSSRFMaxRedirects
	} else if maxRedir > maxSSRFMaxRedirects {
		maxRedir = maxSSRFMaxRedirects
	}

	stripCrossHostHeaders := func(req *http.Request, via []*http.Request) {
		if len(via) == 0 || via[0] == nil || via[0].URL == nil || req == nil || req.URL == nil {
			return
		}
		if strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
			return
		}
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
		for _, hdr := range opts.StripHeadersOnCrossHostRedirect {
			if trimmed := strings.TrimSpace(hdr); trimmed != "" {
				req.Header.Del(trimmed)
			}
		}
	}

	return &http.Client{
		Transport: transport,
		Timeout:   clientTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if opts.AllowPrivate {
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				if _, err := ValidateUpstreamURLWithOptions(req.URL.String(), ssrfOpts); err != nil {
					return err
				}
				stripCrossHostHeaders(req, via)
				return nil
			}

			if !opts.AllowRedirects {
				if len(via) >= 1 {
					return &SSRFBlockedError{
						Target: req.URL.String(),
						Reason: "http redirects are disabled by SSRF policy",
					}
				}
				return nil
			}

			if len(via) > maxRedir {
				return &SSRFBlockedError{
					Target: req.URL.String(),
					Reason: fmt.Sprintf("http redirects exceeded max_redirects (%d)", maxRedir),
				}
			}

			if strings.EqualFold(req.URL.Scheme, "http") {
				for _, prev := range via {
					if prev != nil && prev.URL != nil && strings.EqualFold(prev.URL.Scheme, "https") {
						return &SSRFBlockedError{
							Target: req.URL.String(),
							Reason: "http redirect downgrade from https to http is forbidden",
						}
					}
				}
			}

			if _, err := protocol.ValidateSSRFURLWithOptions(req.Context(), req.URL.String(), ssrfOpts, opts.Resolver); err != nil {
				return wrapProtocolSSRFError(req.URL.String(), err)
			}
			stripCrossHostHeaders(req, via)
			return nil
		},
	}
}
