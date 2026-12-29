package grant

import (
	"context"
	"crypto/elliptic"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func ellipticP256() elliptic.Curve {
	return elliptic.P256()
}

var (
	forbiddenTargetCIDRs = mustParseCIDRs([]string{
		"169.254.0.0/16",     // IPv4 link-local / AWS+Azure+GCP IMDS
		"168.63.129.16/32",   // Azure WireServer metadata / DHCP endpoint
		"fd00:ec2::254/128",  // AWS IPv6 IMDS
		"100.100.100.200/32", // Alibaba Cloud IMDS
		"0.0.0.0/8",          // RFC 1122 "this network"
		"::/96",              // Deprecated IPv4-compatible IPv6
		"::ffff:0:0:0/96",    // IPv4-translated SIIT (RFC 2765)
		"64:ff9b::/96",       // NAT64 IPv4/IPv6 translation (prevents NAT64 IMDS reach)
		"64:ff9b:1::/48",     // NAT64 local-use translation (RFC 8215)
		"2001::/32",          // Teredo IPv4-embedded tunneling
		"2002::/16",          // 6to4 IPv4-embedded tunnel addresses
		"fec0::/10",          // Deprecated IPv6 site-local
		"100::/64",           // Discard-only
	})
	forbiddenPublicCIDRs = mustParseCIDRs([]string{
		"0.0.0.0/8",
		"100.64.0.0/10",      // CGNAT (RFC 6598)
		"168.63.129.16/32",   // Azure WireServer metadata / DHCP endpoint
		"169.254.0.0/16",     // Link-local / IMDS
		"192.0.0.0/24",       // IETF protocol assignments
		"192.0.2.0/24",       // TEST-NET-1
		"198.18.0.0/15",      // Benchmark testing
		"198.51.100.0/24",    // TEST-NET-2
		"203.0.113.0/24",     // TEST-NET-3
		"240.0.0.0/4",        // Reserved / broadcast
		"255.255.255.255/32", // Broadcast
		"::/96",              // Deprecated IPv4-compatible IPv6
		"::ffff:0:0:0/96",    // IPv4-translated SIIT (RFC 2765)
		"64:ff9b::/96",       // NAT64 IPv4/IPv6 translation
		"64:ff9b:1::/48",     // NAT64 local-use translation (RFC 8215)
		"2001::/32",          // Teredo IPv4-embedded tunneling
		"2002::/16",          // 6to4 IPv4-embedded tunnel addresses
		"fec0::/10",          // Deprecated IPv6 site-local
		"100::/64",           // Discard-only
		"fd00:ec2::254/128",  // AWS IPv6 IMDS
	})
)

func mustParseCIDRs(list []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(list))
	for _, s := range list {
		if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// ParseCIDRs parses a comma-separated list of CIDR blocks.
func ParseCIDRs(csv string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, p := range strings.Split(csv, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		_, cidr, err := net.ParseCIDR(p)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", p, err)
		}
		out = append(out, cidr)
	}
	return out, nil
}

// ValidateTargetIP enforces anti-SSRF and anti-DNS-rebinding policy on a resolved target IP.
func ValidateTargetIP(ip net.IP, allowedCIDRs []*net.IPNet) error {
	if ip == nil {
		return fmt.Errorf("nil IP address")
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	// Hard-block loopback, AWS/Azure/GCP IMDS (IPv4 & IPv6), link-local, multicast, unspecified, 0.0.0.0/8
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("SSRF guard blocked forbidden IP %s", ip.String())
	}
	for _, bad := range forbiddenTargetCIDRs {
		if bad.Contains(ip) {
			return fmt.Errorf("SSRF guard blocked forbidden metadata/reserved IP %s", ip.String())
		}
	}
	if len(allowedCIDRs) == 0 {
		return fmt.Errorf("no ALLOWED_CIDRS configured (fail-closed)")
	}
	for _, cidr := range allowedCIDRs {
		if cidr.Contains(ip) {
			return nil
		}
	}
	return fmt.Errorf("target IP %s outside ALLOWED_CIDRS", ip.String())
}

// NewSSRFGuardedDialer returns a net.Dialer whose Control hook validates the resolved IP right before connect().
func NewSSRFGuardedDialer(allowedCIDRs []*net.IPNet) *net.Dialer {
	return &net.Dialer{
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			return ValidateTargetIP(net.ParseIP(host), allowedCIDRs)
		},
	}
}

// ValidatePublicIP blocks loopback, RFC1918/ULA private, link-local/IMDS (IPv4 & IPv6),
// CGNAT (100.64.0.0/10), NAT64 (64:ff9b::/96), reserved IANA ranges, multicast, and unspecified IPs.
func ValidatePublicIP(ip net.IP) error {
	if ip == nil {
		return fmt.Errorf("nil IP address")
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("public-only SSRF guard blocked non-public IP %s", ip.String())
	}
	for _, bad := range forbiddenPublicCIDRs {
		if bad.Contains(ip) {
			return fmt.Errorf("public-only SSRF guard blocked reserved/non-public IP %s", ip.String())
		}
	}
	return nil
}

func isValidRFC1123Label(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 || i == len(label)-1 {
			if !isAlphaNum {
				return false
			}
		} else if !isAlphaNum && c != '-' {
			return false
		}
	}
	return true
}

func isValidPublicTLD(tld string) bool {
	if len(tld) < 2 || len(tld) > 63 {
		return false
	}
	if strings.HasPrefix(tld, "xn--") {
		if len(tld) < 5 || !isValidRFC1123Label(tld) {
			return false
		}
		return true
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	return true
}

// looksLikeAlternateIP detects non-standard IPv4 encodings (decimal integer like 2130706433,
// short dotted like 127.1, octal like 0177.0.0.1, or hex like 0x7f.0.0.1 / 0x7f000001).
func looksLikeAlternateIP(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) == 0 || len(labels) > 4 {
		return false
	}
	for _, lbl := range labels {
		if lbl == "" {
			return false
		}
		if _, err := strconv.ParseUint(lbl, 0, 64); err != nil {
			return false
		}
	}
	return true
}

// ValidateTargetHostStrict validates a target hostname or IP literal (for RDP/SSH/PostgreSQL targets),
// blocking loopback, IMDS/WireServer/metadata IPs & hostnames, alternate IP encodings, and non-RFC1123 hostnames.
func ValidateTargetHostStrict(host string) error {
	if host == "" || host != strings.TrimSpace(host) || len(host) > 253 {
		return fmt.Errorf("invalid target host %q", host)
	}
	if strings.ContainsAny(host, " \t\r\n\x00/\\:@?#[]") {
		return fmt.Errorf("target host %q contains forbidden characters", host)
	}
	h := strings.ToLower(host)
	if strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return fmt.Errorf("target host %q has invalid dot syntax", host)
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return fmt.Errorf("empty target host")
	}
	if ip := net.ParseIP(h); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("target host IP %s is forbidden", ip.String())
		}
		for _, bad := range forbiddenTargetCIDRs {
			if bad.Contains(ip) {
				return fmt.Errorf("target host IP %s is in a forbidden metadata/reserved range", ip.String())
			}
		}
		return nil
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		h == "metadata.google.internal" || strings.HasSuffix(h, ".metadata.google.internal") ||
		h == "metadata.goog" || h == "metadata" || h == "instance-data" {
		return fmt.Errorf("target host %q is a forbidden loopback/metadata hostname", host)
	}
	if looksLikeAlternateIP(h) {
		return fmt.Errorf("target host %q uses forbidden alternate IP notation", host)
	}
	labels := strings.Split(h, ".")
	for _, lbl := range labels {
		if !isValidRFC1123Label(lbl) {
			return fmt.Errorf("target host %q contains invalid DNS label %q", host, lbl)
		}
	}
	return nil
}

// ValidateHTTPSPublicURL validates that rawURL is a clean https:// URL targeting a public DNS hostname
// (no userinfo, no fragment, no raw/alternate IP literals, no localhost/.local/.internal, strict RFC 1123 labels + TLD).
func ValidateHTTPSPublicURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("URL must be a valid https:// URL without userinfo or fragment")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return nil, fmt.Errorf("URL host %q is not a valid public domain", host)
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".arpa") ||
		!strings.Contains(host, ".") {
		return nil, fmt.Errorf("URL host %q is not a public domain", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		return nil, fmt.Errorf("raw IP host %q is not permitted", host)
	}
	if looksLikeAlternateIP(host) {
		return nil, fmt.Errorf("alternate IP host %q is not permitted", host)
	}
	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if !isValidRFC1123Label(lbl) {
			return nil, fmt.Errorf("URL host %q contains invalid DNS label %q", host, lbl)
		}
	}
	if !isValidPublicTLD(labels[len(labels)-1]) {
		return nil, fmt.Errorf("URL host %q has invalid public TLD", host)
	}
	if port := u.Port(); port != "" && port != "443" {
		return nil, fmt.Errorf("non-standard HTTPS port %q is not permitted", port)
	}
	return u, nil
}

// NewPublicOnlyHTTPClient returns an http.Client that refuses to dial any private/loopback/IMDS IP
// after DNS resolution, ignores environment proxies, and refuses HTTP redirects (closing DNS-rebinding and 302-to-internal SSRF).
func NewPublicOnlyHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			return ValidatePublicIP(net.ParseIP(host))
		},
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         dialer.DialContext,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 5 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type connectorProxyAddrCtxKey struct{}

type connectorProxyAwareTransport struct {
	base *http.Transport
}

func canonicalProxyHostPort(prx *url.URL) string {
	if prx == nil || prx.Host == "" {
		return ""
	}
	host := strings.ToLower(prx.Hostname())
	port := prx.Port()
	if port == "" {
		switch strings.ToLower(prx.Scheme) {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func normalizeDialAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.ToLower(addr)
	}
	return net.JoinHostPort(strings.ToLower(host), port)
}

func (t *connectorProxyAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	prx, err := http.ProxyFromEnvironment(req)
	if err != nil {
		return nil, err
	}
	if prx != nil {
		if proxyAddr := canonicalProxyHostPort(prx); proxyAddr != "" {
			req = req.Clone(context.WithValue(req.Context(), connectorProxyAddrCtxKey{}, proxyAddr))
		}
	}
	return t.base.RoundTrip(req)
}

func validateCorporateProxyIP(ip net.IP) error {
	if ip == nil {
		return fmt.Errorf("unparseable peer IP")
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("loopback/IMDS/multicast IP %s forbidden", ip.String())
	}
	for _, bad := range forbiddenTargetCIDRs {
		if bad.Contains(ip) {
			return fmt.Errorf("metadata/forbidden IP %s blocked", ip.String())
		}
	}
	return nil
}

// NewConnectorPublicHTTPClient enforces public-only destination URLs and blocks IMDS/loopback, while permitting
// an administrator-configured corporate HTTPS_PROXY inside a private VPC subnet ONLY for requests that actually
// route through that proxy (never exempting direct or NO_PROXY dials from private-IP SSRF checks).
func NewConnectorPublicHTTPClient(timeout time.Duration) *http.Client {
	publicDialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			return ValidatePublicIP(net.ParseIP(host))
		},
	}
	proxyDialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			return validateCorporateProxyIP(net.ParseIP(host))
		},
	}
	base := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if proxyAddr, ok := ctx.Value(connectorProxyAddrCtxKey{}).(string); ok && proxyAddr != "" && normalizeDialAddr(addr) == proxyAddr {
				return proxyDialer.DialContext(ctx, network, addr)
			}
			return publicDialer.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: &connectorProxyAwareTransport{base: base},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
