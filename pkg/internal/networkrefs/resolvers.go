package networkrefs

import (
	"net"
	"strings"
)

// ResolverRole is an offline identity hint for well-known public resolvers.
// Identity is not a reputation verdict and says nothing about traffic content.
func ResolverRole(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	switch host {
	case "cloudflare-dns.com", "one.one.one.one":
		return "public DNS resolver (Cloudflare)"
	case "dns.google":
		return "public DNS resolver (Google)"
	case "dns.quad9.net":
		return "public DNS resolver (Quad9)"
	case "dns.alidns.com":
		return "public DNS resolver (AliDNS)"
	case "doh.pub", "dot.pub":
		return "public DNS resolver (DNSPod)"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	switch ip.String() {
	case "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001":
		return "public DNS resolver (Cloudflare)"
	case "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844":
		return "public DNS resolver (Google)"
	case "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9":
		return "public DNS resolver (Quad9)"
	case "223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1":
		return "public DNS resolver (AliDNS)"
	case "119.29.29.29":
		return "public DNS resolver (DNSPod)"
	}
	return ""
}

// WebResolverRole requires both a known resolver and its DNS request path.
func WebResolverRole(host, scheme, port, path string) string {
	if (scheme != "https" || port != "" && port != "443") &&
		(scheme != "http" || port != "" && port != "80") {
		return ""
	}
	role := ResolverRole(host)
	if role == "" {
		return ""
	}
	switch path {
	case "/dns-query":
		return role
	case "/resolve":
		if role == "public DNS resolver (Google)" || role == "public DNS resolver (AliDNS)" {
			return role
		}
	case "/d":
		if host == "119.29.29.29" {
			return role
		}
	}
	return ""
}
