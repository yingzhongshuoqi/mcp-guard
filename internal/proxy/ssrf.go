package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

var prefixThisNetwork = netip.MustParsePrefix("0.0.0.0/8")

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

// IsBlockedAddr checks whether addr (after Unmap of IPv4-mapped IPv6) falls into
// any restricted SSRF range: unspecified, loopback, RFC 1918 / ULA private,
// link-local unicast/multicast, multicast, or 0.0.0.0/8 ("this network").
func IsBlockedAddr(addr netip.Addr) bool {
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

// ValidateUpstreamURL validates scheme (http/https only), non-empty host, and
// blocks literal IPv4/IPv6 as well as inet_aton-style non-canonical IPv4 literals
// (integer, octal, hex, shorthand) before dialing when allowPrivate is false.
func ValidateUpstreamURL(rawURL string, allowPrivate bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, &SSRFBlockedError{Target: rawURL, Reason: "invalid url"}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, &SSRFBlockedError{
			Target: rawURL,
			Reason: fmt.Sprintf("scheme %q is not permitted (only http/https)", u.Scheme),
		}
	}
	host := u.Hostname()
	if host == "" {
		return nil, &SSRFBlockedError{Target: rawURL, Reason: "empty hostname"}
	}

	if !allowPrivate {
		// Check canonical IPv4 / IPv6 (including IPv4-mapped IPv6 like ::ffff:127.0.0.1).
		if ip, err := netip.ParseAddr(host); err == nil {
			if IsBlockedAddr(ip) {
				return nil, &SSRFBlockedError{
					Target: rawURL,
					Reason: fmt.Sprintf("ip %s is in a blocked range", ip.Unmap()),
				}
			}
		} else if ip, ok := parseNonCanonicalIPv4(host); ok {
			// Block inet_aton-style forms (2130706433, 0177.0.0.1, 0x7f000001, 127.1)
			// deterministically prior to DNS so CGO_ENABLED=0 pure-Go resolvers cannot turn them into NXDOMAIN.
			if IsBlockedAddr(ip) {
				return nil, &SSRFBlockedError{
					Target: rawURL,
					Reason: fmt.Sprintf("non-canonical ipv4 %q resolves to blocked ip %s", host, ip),
				}
			}
		}
	}

	return u, nil
}

// NewSSRFHTTPClient constructs an *http.Client that enforces post-DNS, pre-connect
// IP validation via net.Dialer.Control (stripping IPv4-mapped IPv6 via Unmap)
// and validates redirect targets when allowPrivate is false.
func NewSSRFHTTPClient(allowPrivate bool, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	if !allowPrivate {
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

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if _, err := ValidateUpstreamURL(req.URL.String(), allowPrivate); err != nil {
				return err
			}
			return nil
		},
	}
}

// parseNonCanonicalIPv4 parses inet_aton-style IPv4 strings (1-4 parts in decimal,
// octal with leading 0, or hex with 0x prefix).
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
