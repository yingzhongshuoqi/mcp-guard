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
	u, err := protocol.ValidateSSRFURLStatic(rawURL, allowPrivate)
	if err != nil {
		return nil, wrapProtocolSSRFError(rawURL, err)
	}
	return u, nil
}

// ValidateToolArgURL validates a tool argument URL against SSRF rules including
// reserved CIDRs and DNS resolution when allowPrivate is false.
func ValidateToolArgURL(ctx context.Context, rawURL string, allowPrivate bool) error {
	_, err := protocol.ValidateSSRFURL(ctx, rawURL, allowPrivate)
	if err != nil {
		return wrapProtocolSSRFError(rawURL, err)
	}
	return nil
}

const (
	defaultSSRFMaxRedirects = 3
	maxSSRFMaxRedirects     = 5
)

// SSRFClientOptions configures anti-SSRF HTTP client construction.
type SSRFClientOptions struct {
	AllowPrivate                    bool
	AllowRedirects                  bool
	MaxRedirects                    int
	Timeout                         time.Duration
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

	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	if !opts.AllowPrivate {
		dialer.Control = func(network, address string, c syscall.RawConn) error {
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
			if IsBlockedAddr(ip) {
				return &SSRFBlockedError{
					Target: address,
					Reason: fmt.Sprintf("resolved ip %s is in a blocked range", ip.Unmap()),
				}
			}
			return nil
		}
	}

	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   128,
		MaxConnsPerHost:       0,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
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
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if opts.AllowPrivate {
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				if _, err := ValidateUpstreamURL(req.URL.String(), true); err != nil {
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

			if _, err := protocol.ValidateSSRFURL(req.Context(), req.URL.String(), false, opts.Resolver); err != nil {
				return wrapProtocolSSRFError(req.URL.String(), err)
			}
			stripCrossHostHeaders(req, via)
			return nil
		},
	}
}
