package networkrefs

import (
	"net"
	"net/url"
	"strings"
)

const (
	ExternalIPLookupRole           = "External IP lookup"
	PublicDNSResolverReferenceRole = "Public DNS resolver reference"
	SDKDocumentationReferenceRole  = "SDK documentation reference"
	NetworkBaseReferenceRole       = "Network / version-shaped address reference"
)

// ReferenceOnlyNetworkRole distinguishes fixed infrastructure and ordinary web
// references from independently actionable endpoint IOCs. These are exact
// identities and bounded requests, never suffix allowlists: a tenant, custom
// port, userinfo redirect, or arbitrary data-bearing path retains its evidence.
// The role describes the reference, not the reputation of its owner.
func ReferenceOnlyNetworkRole(value string) string {
	value = strings.TrimSpace(value)
	host := strings.ToLower(strings.TrimSuffix(value, "."))
	u, err := url.Parse(value)
	explicit := err == nil && u.Hostname() != ""
	if explicit {
		host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	} else if bareHost, _, err := net.SplitHostPort(value); err == nil {
		if ip := net.ParseIP(bareHost); ip != nil {
			if ip.String() == "10.0.2.2" {
				return LocalEmulatorAddressRole
			}
			if ip.IsLoopback() || ip.IsUnspecified() {
				return "Local address reference"
			}
		}
		// An explicit port supplies independent endpoint context.
		return ""
	} else if strings.ContainsAny(value, "/\\?#@") {
		return ""
	}
	privateAddress := false
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if ip.String() == "10.0.2.2" {
			return LocalEmulatorAddressRole
		}
		if ip.IsLoopback() || ip.IsUnspecified() {
			return "Local address reference"
		}
		privateAddress = ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
	}
	if explicit {
		if u.User != nil || u.Fragment != "" ||
			!((u.Scheme == "https" && (u.Port() == "" || u.Port() == "443")) || (u.Scheme == "http" && (u.Port() == "" || u.Port() == "80"))) {
			return ""
		}
	}
	path := ""
	if explicit {
		path = u.EscapedPath()
	}
	root := path == "" || path == "/"
	noQuery := !explicit || u.RawQuery == "" && !u.ForceQuery
	// Bare local tunnel addresses are useful configuration context. A private
	// host with a custom path/port is instead an independently supplied endpoint
	// (for example, a LAN controller); do not hide that request behind its scope.
	if privateAddress && root && noQuery {
		return "Local address reference"
	}
	// A bare X.0.0.0 constant commonly comes from a browser version or a
	// network base. It is context rather than a blocking IOC. An explicit URL
	// or host:port supplies independent address evidence and remains visible.
	if !explicit && !strings.Contains(host, ":") {
		if ip := net.ParseIP(host).To4(); ip != nil && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 {
			return NetworkBaseReferenceRole
		}
	}
	if ResolverRole(host) != "" && (root && noQuery || explicit && WebResolverRole(host, u.Scheme, u.Port(), path) != "" && noQuery) {
		return PublicDNSResolverReferenceRole
	}
	if host == "issuetracker.google.com" && (!explicit || path == "/issues/new" && diagnosticQuery(u)) {
		return SDKDocumentationReferenceRole
	}
	switch host {
	case "api.ipify.org", "api64.ipify.org", "api6.ipify.org":
		if root && (!explicit || ipifyQuery(u)) {
			return ExternalIPLookupRole
		}
	case "checkip.amazonaws.com", "icanhazip.com", "ipv4.icanhazip.com", "ipv6.icanhazip.com":
		if root && noQuery {
			return ExternalIPLookupRole
		}
	case "ifconfig.me":
		if (root || path == "/ip") && noQuery {
			return ExternalIPLookupRole
		}
	}
	if root && noQuery {
		switch host {
		case "bing.com", "www.bing.com", "google.com", "www.google.com", "play.google.com", "facebook.com", "www.facebook.com", "twitter.com", "www.twitter.com", "youtube.com", "www.youtube.com", "doubleclick.net", "googlesyndication.com", "adservice.google.com":
			return "Generic web reference"
		}
	}
	return ""
}

func diagnosticQuery(u *url.URL) bool {
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}
	for key, values := range q {
		if key != "component" && key != "template" || len(values) != 1 || values[0] == "" {
			return false
		}
		for _, c := range values[0] {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

func ipifyQuery(u *url.URL) bool {
	if u.RawQuery == "" {
		return !u.ForceQuery
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) != 1 || len(q["format"]) != 1 {
		return false
	}
	return q.Get("format") == "json" || q.Get("format") == "text"
}

// SSH extension names use the RFC name@domain namespace; they are not contact
// addresses. Restrict this to known complete identifiers so real addresses at
// the same organizations remain visible.
func IsSSHProtocolIdentifier(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "auth-agent@openssh.com", "auth-agent-req@openssh.com", "hardlink@openssh.com", "keepalive@jcraft.com", "no-more-sessions@openssh.com", "posix-rename@openssh.com", "statvfs@openssh.com", "fstatvfs@openssh.com", "zlib@openssh.com", "fsync@openssh.com", "expand-path@openssh.com", "limits@openssh.com", "copy-data@openssh.com", "newline@sftp.vandyke.com", "check-file@ietf.org", "keepalive@openssh.com", "exit-status@ssh.com":
		return true
	}
	return false
}
