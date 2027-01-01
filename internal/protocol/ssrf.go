package protocol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

var (
	prefixThisNetwork         = netip.MustParsePrefix("0.0.0.0/8")
	prefixCGNAT               = netip.MustParsePrefix("100.64.0.0/10")
	prefixIETFProtocol        = netip.MustParsePrefix("192.0.0.0/24")
	prefixBenchmarking        = netip.MustParsePrefix("198.18.0.0/15")
	prefixNAT64WellKnown      = netip.MustParsePrefix("64:ff9b::/96")
	prefixNAT64Local          = netip.MustParsePrefix("64:ff9b:1::/48")
	prefixMetadataLinkLocalV4 = netip.MustParsePrefix("169.254.0.0/16")
	prefixMetadataAlibaba     = netip.MustParsePrefix("100.100.100.200/32")
	prefixMetadataAWSEC2V6    = netip.MustParsePrefix("fd00:ec2::254/128")
)

// SSRFOptions configures fine-grained CIDR and hostname allowlisting on top of
// baseline SSRF protections.
type SSRFOptions struct {
	AllowPrivate bool
	AllowedCIDRs []netip.Prefix
	AllowedHosts []string
}

// HostResolver resolves hostnames to IP addresses for SSRF validation.
type HostResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// SSRFBlockedError indicates a URL or resolved target IP was blocked by the
// anti-SSRF guard (-32017 ERR_SSRF_BLOCKED).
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

// ErrorCode returns ErrSSRFBlocked (-32017).
func (e *SSRFBlockedError) ErrorCode() int {
	return ErrSSRFBlocked
}

// Unwrap allows AsProtocolError to extract a -32017 ProtocolError.
func (e *SSRFBlockedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return &ProtocolError{
		Code:    ErrSSRFBlocked,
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
	if pe, ok := AsProtocolError(err); ok && pe.Code == ErrSSRFBlocked {
		return true
	}
	return false
}

func isCloudMetadataIP(a netip.Addr) bool {
	if a.Is4() {
		return prefixMetadataLinkLocalV4.Contains(a) || prefixMetadataAlibaba.Contains(a)
	}
	if a.Is6() {
		if prefixMetadataAWSEC2V6.Contains(a) {
			return true
		}
		if prefixNAT64WellKnown.Contains(a) {
			b := a.As16()
			embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			return isCloudMetadataIP(embedded)
		}
	}
	return false
}

func isAllowedSSRFHost(lowerHost string, allowedHosts []string) bool {
	if lowerHost == "" || len(allowedHosts) == 0 {
		return false
	}
	for _, h := range allowedHosts {
		norm := strings.ToLower(strings.TrimRight(strings.TrimSpace(h), "."))
		if norm != "" && !strings.Contains(norm, "*") && norm == lowerHost {
			return true
		}
	}
	return false
}

func isCIDRAllowed(a, orig netip.Addr, allowedCIDRs []netip.Prefix) bool {
	for _, p := range allowedCIDRs {
		if !p.IsValid() {
			continue
		}
		if p.Contains(a) {
			return true
		}
		if orig.IsValid() && p.Contains(orig.WithZone("")) {
			return true
		}
	}
	return false
}

func isDefaultBlockedSSRFIP(a netip.Addr) bool {
	if a.IsUnspecified() ||
		a.IsLoopback() ||
		a.IsPrivate() ||
		a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() ||
		a.IsMulticast() {
		return true
	}
	if a.Is4() {
		return prefixThisNetwork.Contains(a) ||
			prefixCGNAT.Contains(a) ||
			prefixIETFProtocol.Contains(a) ||
			prefixBenchmarking.Contains(a)
	}
	if prefixNAT64WellKnown.Contains(a) || prefixNAT64Local.Contains(a) {
		return true
	}
	return false
}

// IsBlockedSSRFIPWithOptions checks whether ip (after Unmap of IPv4-mapped IPv6)
// is blocked under opts:
//   - IPs matching opts.AllowedCIDRs are explicitly permitted first;
//   - cloud metadata ranges (169.254.0.0/16, 100.100.100.200/32, fd00:ec2::254/128)
//     remain blocked even when opts.AllowPrivate is true unless explicitly present in opts.AllowedCIDRs;
//   - otherwise non-metadata private/loopback ranges are permitted when opts.AllowPrivate is true,
//     and restricted SSRF ranges are blocked when opts.AllowPrivate is false.
func IsBlockedSSRFIPWithOptions(ip netip.Addr, opts SSRFOptions) bool {
	a := ip.Unmap().WithZone("")
	if !a.IsValid() {
		return true
	}
	if isCIDRAllowed(a, ip, opts.AllowedCIDRs) {
		return false
	}
	if isCloudMetadataIP(a) {
		return true
	}
	if opts.AllowPrivate {
		return false
	}
	return isDefaultBlockedSSRFIP(a)
}

// IsBlockedSSRFIP checks whether ip (after Unmap of IPv4-mapped IPv6 and
// embedded IPv4 inspection for NAT64) falls into any restricted SSRF range:
//   - invalid / unspecified / loopback / RFC 1918 & ULA private
//   - link-local unicast / link-local multicast / multicast
//   - 0.0.0.0/8 ("this network")
//   - 100.64.0.0/10 (RFC 6598 CGNAT, incl. 100.100.100.200)
//   - 192.0.0.0/24 (IETF protocol assignments)
//   - 198.18.0.0/15 (Benchmarking)
//   - 64:ff9b::/96 (NAT64 well-known) & 64:ff9b:1::/48 (NAT64 local-use)
func IsBlockedSSRFIP(ip netip.Addr) bool {
	return IsBlockedSSRFIPWithOptions(ip, SSRFOptions{})
}

// IsBlockedSSRFNetIP checks a net.IP against IsBlockedSSRFIP.
func IsBlockedSSRFNetIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return IsBlockedSSRFIP(addr)
}

// ValidateSSRFURLStaticWithOptions validates URL scheme (http/https only), host,
// localhost/.localhost rules, and literal/non-canonical IP addresses under opts
// without performing DNS lookup.
func ValidateSSRFURLStaticWithOptions(rawURL string, opts SSRFOptions) error {
	_, err := validateSSRFURLStaticWithOptions(rawURL, opts)
	return err
}

func validateSSRFURLStaticWithOptions(rawURL string, opts SSRFOptions) (*url.URL, error) {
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
	rawHost := u.Hostname()
	host := strings.TrimRight(rawHost, ".")
	if host == "" {
		return nil, &SSRFBlockedError{Target: rawURL, Reason: "empty hostname"}
	}

	lowerHost := strings.ToLower(host)
	hostAllowed := isAllowedSSRFHost(lowerHost, opts.AllowedHosts)
	effectiveOpts := opts
	if hostAllowed {
		effectiveOpts.AllowPrivate = true
	}

	if !effectiveOpts.AllowPrivate {
		if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
			return nil, &SSRFBlockedError{
				Target: rawURL,
				Reason: fmt.Sprintf("host %q resolves to loopback localhost", rawHost),
			}
		}
	}

	// 即使 AllowPrivate 为 true，仍需剥离 zone 后校验字面量 IP 与非规范 IPv4，确保云元数据网段默认拦截。
	ipHost := host
	if pct := strings.IndexByte(ipHost, '%'); pct >= 0 {
		ipHost = ipHost[:pct]
	}
	if ip, err := netip.ParseAddr(ipHost); err == nil {
		if IsBlockedSSRFIPWithOptions(ip, effectiveOpts) {
			return nil, &SSRFBlockedError{
				Target: rawURL,
				Reason: fmt.Sprintf("ip %s is in a blocked range", ip.Unmap()),
			}
		}
		return u, nil
	}
	if ip, ok := ParseNonCanonicalIPv4(host); ok {
		if IsBlockedSSRFIPWithOptions(ip, effectiveOpts) {
			return nil, &SSRFBlockedError{
				Target: rawURL,
				Reason: fmt.Sprintf("non-canonical ipv4 %q resolves to blocked ip %s", rawHost, ip),
			}
		}
		return u, nil
	}

	return u, nil
}

// ValidateSSRFURLStatic validates URL scheme (http/https only), non-empty host,
// localhost/.localhost forms, literal IPv4/IPv6 addresses, and inet_aton-style
// non-canonical IPv4 literals (integer, octal, hex, shorthand) without DNS lookup.
func ValidateSSRFURLStatic(rawURL string, allowPrivate bool) (*url.URL, error) {
	if err := ValidateSSRFURLStaticWithOptions(rawURL, SSRFOptions{AllowPrivate: allowPrivate}); err != nil {
		return nil, err
	}
	u, _ := url.Parse(strings.TrimSpace(rawURL))
	return u, nil
}

// ValidateSSRFURLWithOptions validates rawURL against SSRF rules under opts,
// including DNS resolution when required, and returns the validated/resolved IPs.
func ValidateSSRFURLWithOptions(ctx context.Context, rawURL string, opts SSRFOptions, resolver ...HostResolver) ([]netip.Addr, error) {
	u, err := validateSSRFURLStaticWithOptions(rawURL, opts)
	if err != nil {
		return nil, err
	}

	host := strings.TrimRight(u.Hostname(), ".")
	ipHost := host
	if pct := strings.IndexByte(ipHost, '%'); pct >= 0 {
		ipHost = ipHost[:pct]
	}
	if ip, err := netip.ParseAddr(ipHost); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if ip, ok := ParseNonCanonicalIPv4(host); ok {
		return []netip.Addr{ip.Unmap()}, nil
	}

	lowerHost := strings.ToLower(host)
	hostAllowed := isAllowedSSRFHost(lowerHost, opts.AllowedHosts)
	effectiveOpts := opts
	if hostAllowed {
		effectiveOpts.AllowPrivate = true
	}

	var explicitResolver HostResolver
	if len(resolver) > 0 && resolver[0] != nil {
		explicitResolver = resolver[0]
	}
	// 当允许私网且未传入显式 resolver 时，跳过外部 DNS 查询以保持离线/直连场景兼容性；
	// 若显式传入 resolver（或未开 AllowPrivate），则解析并校验所有返回的 IP（含云元数据拦截）。
	if effectiveOpts.AllowPrivate && explicitResolver == nil {
		return nil, nil
	}

	res := explicitResolver
	if res == nil {
		res = net.DefaultResolver
	}
	if ctx == nil {
		ctx = context.Background()
	}

	addrs, err := res.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, &SSRFBlockedError{
			Target: rawURL,
			Reason: fmt.Sprintf("dns lookup failed for %q: %v", host, err),
		}
	}
	if len(addrs) == 0 {
		return nil, &SSRFBlockedError{
			Target: rawURL,
			Reason: fmt.Sprintf("dns lookup returned no addresses for %q", host),
		}
	}
	resolved := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if IsBlockedSSRFIPWithOptions(addr, effectiveOpts) {
			return nil, &SSRFBlockedError{
				Target: rawURL,
				Reason: fmt.Sprintf("host %q resolved to blocked ip %s", host, addr.Unmap()),
			}
		}
		resolved = append(resolved, addr.Unmap())
	}
	return resolved, nil
}

// ValidateSSRFURL validates rawURL against SSRF rules including DNS resolution
// via resolver (defaulting to net.DefaultResolver) when allowPrivate is false.
func ValidateSSRFURL(ctx context.Context, rawURL string, allowPrivate bool, resolver ...HostResolver) (*url.URL, error) {
	if _, err := ValidateSSRFURLWithOptions(ctx, rawURL, SSRFOptions{AllowPrivate: allowPrivate}, resolver...); err != nil {
		return nil, err
	}
	u, _ := url.Parse(strings.TrimSpace(rawURL))
	return u, nil
}

// ParseNonCanonicalIPv4 parses inet_aton-style IPv4 strings (1-4 parts in decimal,
// octal with leading 0, or hex with 0x prefix).
func ParseNonCanonicalIPv4(host string) (netip.Addr, bool) {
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
