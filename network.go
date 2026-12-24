package opentivec

import (
	"net"
	"net/netip"
	"strings"
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	privateV4   = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
	}
	privateV6 = []netip.Prefix{
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
	}
)

// WithoutPort strips an optional :port from a host header value (supporting IPv6 brackets).
func WithoutPort(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}

// ClientNetwork normalizes an IP for identity/ban keying: IPv4 as-is, IPv6 masked to /64.
func ClientNetwork(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return strings.TrimSpace(ip)
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	p, err := addr.Prefix(64)
	if err != nil {
		return addr.String()
	}
	return p.String()
}

// RecoveryNetwork returns the /24 (IPv4) or /48 (IPv6) neighborhood used for fingerprint recovery.
func RecoveryNetwork(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.Addr().String()
}

// IsCGNAT reports whether ip falls within RFC 6598 carrier-grade NAT space (100.64.0.0/10).
func IsCGNAT(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.Is4() && cgnatPrefix.Contains(addr)
}

// IsPrivateIP reports whether ip is a loopback, link-local, or private RFC1918/ULA address.
func IsPrivateIP(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	prefixes := privateV6
	if addr.Is4() {
		prefixes = privateV4
	}
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ParseCIDRs parses a list of CIDR strings or single IP strings into netip.Prefix values.
func ParseCIDRs(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			out = append(out, p)
			continue
		}
		if addr, err := netip.ParseAddr(item); err == nil {
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

// InPrefixes reports whether ip falls in any of prefixes.
func InPrefixes(ip string, prefixes []netip.Prefix) bool {
	if len(prefixes) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ClassifySharedIP returns the static shared-egress reason for ip
// (SharedReasonCGNAT, SharedReasonPrivate, or SharedReasonConfiguredCIDR),
// or "" when ip is treated as an individual address.
func ClassifySharedIP(ip string, sharedPrefixes []netip.Prefix, privateIndividual bool) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	if IsCGNAT(ip) {
		return SharedReasonCGNAT
	}
	if !privateIndividual && IsPrivateIP(ip) {
		return SharedReasonPrivate
	}
	if InPrefixes(ip, sharedPrefixes) {
		return SharedReasonConfiguredCIDR
	}
	return ""
}
