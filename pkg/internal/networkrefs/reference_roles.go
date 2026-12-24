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
	GooglePlatformReferenceRole    = "Google ad / platform reference"
	NetworkBaseReferenceRole       = "Network / version-shaped address reference"
	FirebaseDynamicLinkRole        = "Firebase Dynamic Link reference"
	// CommentReferenceRole marks URLs found inside source comments: they
	// are provenance (JSDoc, copyright headers, commented-out code), never
	// executable network evidence.
	CommentReferenceRole = "Code comment reference"
	// PlaceholderReferenceRole marks IANA-reserved / documentation example
	// domains that can never resolve to an application endpoint.
	PlaceholderReferenceRole = "Placeholder / example domain reference"
)

// IsPlaceholderHost reports whether host is an exact placeholder domain
// (example.com/.org/.net, foo.com, mydomain.com and their www forms).
// Subdomains such as api.example.com are deliberately not covered: they
// keep their independent endpoint classification.
func IsPlaceholderHost(host string) bool {
	switch strings.ToLower(strings.TrimSuffix(host, ".")) {
	case "example.com", "www.example.com",
		"example.org", "www.example.org",
		"example.net", "www.example.net",
		"foo.com", "www.foo.com",
		"mydomain.com", "www.mydomain.com":
		return true
	}
	return false
}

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
		if u.User != nil ||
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
	if noQuery && IsPlaceholderHost(host) {
		return PlaceholderReferenceRole
	}
	if noQuery {
		if role := documentationReferenceRole(host, path); role != "" {
			return role
		}
	}
	// Documentation anchors and XML feature identifiers are part of the
	// reference. Other fragment-bearing URLs retain their independent context.
	if explicit && u.Fragment != "" {
		return ""
	}
	if googlePlatformReference(host, path, u) {
		return GooglePlatformReferenceRole
	}
	// Firebase Dynamic Links use customer-specific subdomains of page.link.
	// A plain short-link path is a share/navigation reference; query parameters
	// can carry the destination URL and remain actionable endpoint evidence.
	if noQuery && strings.HasSuffix(host, ".page.link") && len(host) > len(".page.link") {
		return FirebaseDynamicLinkRole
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
		case "bing.com", "www.bing.com", "google.com", "facebook.com", "www.facebook.com", "twitter.com", "www.twitter.com", "youtube.com", "www.youtube.com", "doubleclick.net", "googlesyndication.com":
			return "Generic web reference"
		}
	}
	return ""
}

// IsDocumentationHost identifies the exact hosts covered by the bounded
// documentation classifier, without treating every path as documentation.
func IsDocumentationHost(host string) bool {
	return documentationReferenceRole(strings.ToLower(strings.TrimSuffix(host, ".")), "") != ""
}

// IsGooglePlatformHost identifies the exact names covered by the platform
// reference classifier. Do not extend this to service or tenant suffixes.
func IsGooglePlatformHost(host string) bool {
	return googlePlatformReference(strings.ToLower(strings.TrimSuffix(host, ".")), "", nil)
}

func googlePlatformReference(host, path string, u *url.URL) bool {
	root := path == "" || path == "/"
	if u != nil && (u.RawQuery != "" || u.ForceQuery) {
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return false
		}
		switch host {
		case "pagead2.googlesyndication.com":
			// Fixed SDK diagnostics, not a general ad host or query exception.
			return path == "/pagead/gen_204" && len(q) == 1 && exactQueryValue(q, "id", "gmob-apps") ||
				path == "/pagead/ping" && len(q) == 2 && exactQueryValue(q, "e", "2") && exactQueryValue(q, "f", "1")
		case "play.google.com":
			return path == "/store/apps/details" && len(q) == 1 && len(q["id"]) == 1 && androidPackageID(q.Get("id"))
		}
		return false
	}
	switch host {
	case "admob-gmats.uc.r.appspot.com":
		return root
	case "adservice.google.com":
		return root || path == "/getconfig/pubvendors"
	case "csi.gstatic.com":
		return root || path == "/csi"
	case "googleads.g.doubleclick.net":
		return root || path == "/pagead/ads" || path == "/mads/gma" ||
			googleSDKAssetPath(path, "/mads/static/mad/sdk/native/")
	case "pagead2.googlesyndication.com":
		return root || path == "/pagead/ads" || path == "/pagead/gen_204" || path == "/pagead/ping" || path == "/pagead/js/adsbygoogle.js"
	case "imasdk.googleapis.com":
		return root || googleSDKAssetPath(path, "/js/sdkloader/", "/admob/sdkloader/")
	case "www.google.com":
		switch path {
		case "/generate_204", "/dfp/debugSignals", "/dfp/inAppPreview", "/dfp/linkDevice", "/dfp/sendDebugData":
			return true
		}
		return root
	case "goo.gl":
		// This SDK help redirect is a fixed reference. Arbitrary short URLs
		// on the same host can still deliver an external payload.
		return root || path == "/J1sWQy"
	case "play.google.com":
		return root || path == "/store" || path == "/store/apps"
	}
	return false
}

func googleSDKAssetPath(path string, prefixes ...string) bool {
	return !strings.Contains(path, "..") && !strings.Contains(path, "%") &&
		(strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".html")) && hasPathPrefix(path, prefixes...)
}

func exactQueryValue(q url.Values, key, value string) bool {
	v := q[key]
	return len(v) == 1 && v[0] == value
}

func androidPackageID(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) < 2 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for i, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && (c >= '0' && c <= '9' || c == '_')) {
				return false
			}
		}
	}
	return true
}

// IsLegacyContextReferenceRole marks literal context records that are kept in
// the reference inventory instead of the endpoint and HTTP finding streams.
func IsLegacyContextReferenceRole(role string) bool {
	switch role {
	case SDKDocumentationReferenceRole, GooglePlatformReferenceRole, IMAServiceReferenceRole, FirebaseDynamicLinkRole:
		return true
	}
	return false
}

// documentationReferenceRole matches exact documentation/namespace hosts and
// their conventional content paths. Arbitrary query-bearing URLs, custom
// subdomains, and paths that look like service APIs are intentionally omitted.
func documentationReferenceRole(host, path string) string {
	path = strings.ToLower(path)
	root := path == "" || path == "/"
	switch host {
	case "www.w3.org":
		yearNamespace := len(path) >= 6 && path[0] == '/' && path[5] == '/' &&
			(path[1:3] == "19" || path[1:3] == "20") && path[3] >= '0' && path[3] <= '9' && path[4] >= '0' && path[4] <= '9'
		if root || path == "/graphics/svg/1.1/dtd/svg11.dtd" || strings.HasPrefix(path, "/xml/") || strings.HasPrefix(path, "/ns/") || strings.HasPrefix(path, "/tr/") || yearNamespace {
			return SDKDocumentationReferenceRole
		}
	case "schemas.microsoft.com":
		// Microsoft XML namespaces in manifests, Office documents, DRM,
		// and WPF resources are identifiers, not endpoint requests.
		if root || !strings.ContainsAny(path, "%\\") && !strings.Contains(path, "..") &&
			hasPathPrefix(path, "/asm.v1/", "/office/", "/drm/", "/windows/", "/winfx/", "/wmi/", "/sharepoint/", "/visualstudio/", "/.netframework/") {
			return SDKDocumentationReferenceRole
		}
	case "xmlpull.org", "www.xmlpull.org":
		if root || hasPathPrefix(path, "/v1/doc/") {
			return SDKDocumentationReferenceRole
		}
	case "ns.adobe.com":
		if root || strings.HasPrefix(path, "/xap/") || strings.HasPrefix(path, "/pdf/") || strings.HasPrefix(path, "/photoshop/") {
			return SDKDocumentationReferenceRole
		}
	case "developer.android.com":
		if root || hasPathPrefix(path, "/guide/", "/reference/", "/training/", "/studio/", "/build/", "/distribute/", "/design/", "/topic/", "/jetpack/", "/privacy/", "/kotlin/") {
			return SDKDocumentationReferenceRole
		}
	case "developer.apple.com":
		if root || hasPathPrefix(path, "/documentation/", "/library/", "/videos/", "/forums/", "/streaming/") {
			return SDKDocumentationReferenceRole
		}
	case "developers.google.com":
		if root || hasPathPrefix(path, "/android/", "/identity/", "/workspace/", "/maps/", "/youtube/", "/admob/", "/firebase/", "/machine-learning/", "/web/", "/oauthplayground/") {
			return SDKDocumentationReferenceRole
		}
	case "youtrack.jetbrains.com":
		if root || strings.HasPrefix(path, "/articles/") || youTrackIssuePath(path) {
			return SDKDocumentationReferenceRole
		}
	case "issuetracker.google.com":
		if root || googleIssueTrackerPath(path) {
			return SDKDocumentationReferenceRole
		}
	case "support.google.com":
		if root || hasPathPrefix(path, "/accounts/", "/android/", "/chrome/", "/googleplay/", "/mail/", "/photos/", "/youtube/", "/websearch/", "/dfp_premium/answer/") {
			return SDKDocumentationReferenceRole
		}
	case "aomedia.org":
		if root || strings.HasPrefix(path, "/emsg/") || strings.HasPrefix(path, "/av1/") {
			return SDKDocumentationReferenceRole
		}
	case "tizen.org":
		if root || hasPathPrefix(path, "/developer/", "/docs/", "/application/", "/api/") || path == "/system/model_name" || path == "/feature/platform.version" {
			return SDKDocumentationReferenceRole
		}
	case "www.slf4j.org", "slf4j.org":
		// LoggerFactory's "no binding" diagnostic links here
		// (www.slf4j.org/codes.html#StaticLoggerBinder etc.).
		if root || path == "/codes.html" {
			return SDKDocumentationReferenceRole
		}
	case "www.amazon.com", "amazon.com":
		// The Amazon IAP SDK's fixed "get the Amazon Appstore" intent
		// link (amazon.com/gp/mas/get-appstore/android/ref=...).
		if root || strings.HasPrefix(path, "/gp/mas/get-appstore/") {
			return SDKDocumentationReferenceRole
		}
	case "www.pixijs.com", "pixijs.com":
		// PixiJS's fixed console banner URL ("PixiJS x.x.x - http://
		// www.pixijs.com/") is library branding printed to the console,
		// not an application endpoint.
		if root {
			return SDKDocumentationReferenceRole
		}
	}
	return ""
}

func hasPathPrefix(path string, prefixes ...string) bool {
	for _, prefix := range prefixes {
		if path == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func youTrackIssuePath(path string) bool {
	if !strings.HasPrefix(path, "/issue/") {
		return false
	}
	issue := strings.TrimPrefix(path, "/issue/")
	key, _, _ := strings.Cut(issue, "/")
	if len(key) < 4 {
		return false
	}
	hyphen := strings.LastIndexByte(key, '-')
	if hyphen < 1 || hyphen == len(key)-1 {
		return false
	}
	for _, c := range key[:hyphen] {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	for _, c := range key[hyphen+1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func googleIssueTrackerPath(path string) bool {
	if path == "/issues/new" {
		return true
	}
	if !strings.HasPrefix(path, "/issues/") {
		return false
	}
	id := strings.TrimPrefix(path, "/issues/")
	if id == "" {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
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
