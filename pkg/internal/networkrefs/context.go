package networkrefs

import (
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
)

const IMAServiceReferenceRole = "Google IMA SDK service reference"
const LocalEmulatorAddressRole = "Local / emulator address"

// SDKServiceReferenceRole identifies service constants by both their exact
// host and owning SDK namespace. App code and arbitrary App Engine tenants
// must retain their independent endpoint evidence.
// canonicalSourcePath is a canonical smali path without a report line suffix.
func SDKServiceReferenceRole(host, canonicalSourcePath string) string {
	source := strings.TrimPrefix(strings.ToLower(strings.ReplaceAll(canonicalSourcePath, "\\", "/")), "smali/")
	// IMA ships service constants both in interactivemedia and in its PAL
	// implementation under Play services. Advertising-ID's own fixed pagead2
	// ping is also SDK provenance, not an independent app endpoint.
	ima := strings.HasPrefix(source, "com/google/ads/interactivemedia/") || strings.HasPrefix(source, "com/google/android/gms/internal/pal/")
	advertisingID := strings.HasPrefix(source, "com/google/android/gms/ads/identifier/") && strings.EqualFold(strings.TrimSuffix(host, "."), "pagead2.googlesyndication.com")
	if !ima && !advertisingID {
		return ""
	}
	switch strings.ToLower(strings.TrimSuffix(host, ".")) {
	case "admob-gmats.uc.r.appspot.com", "googleads.g.doubleclick.net", "imasdk.googleapis.com", "pagead2.googlesyndication.com", "www.google.com":
		return IMAServiceReferenceRole
	}
	return ""
}

// SDKServiceURLReferenceRole applies SDK provenance only to a literal service
// identity, not to a URL with credentials, parameters or an unexpected port.
func SDKServiceURLReferenceRole(value, canonicalSourcePath string) string {
	value = strings.TrimSpace(value)
	if !strings.Contains(value, "://") {
		return SDKServiceReferenceRole(value, canonicalSourcePath)
	}
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || !noSensitiveURLDecoration(u) {
		return ""
	}
	return SDKServiceReferenceRole(u.Hostname(), canonicalSourcePath)
}

// IsDocumentationSourcePath recognizes Markdown and conventional packaged
// text documents, not executable or configuration files such as README.js or
// LICENSE_config.json.
func IsDocumentationSourcePath(source string) bool {
	base := path.Base(strings.ToLower(strings.ReplaceAll(source, "\\", "/")))
	ext := path.Ext(base)
	switch ext {
	case ".md", ".markdown":
		return true
	case "", ".rst", ".txt":
		stem := strings.TrimSuffix(base, ext)
		for _, prefix := range []string{"readme", "license", "licence", "notice", "changelog", "contributing"} {
			if strings.HasPrefix(stem, prefix) {
				return true
			}
		}
	}
	return IsLicenseDocumentPath(source)
}

// DocumentationSourceReferenceRole identifies URLs quoted in documentation.
// A request evidenced separately in code is not a documentation witness.
func DocumentationSourceReferenceRole(value, source string) string {
	if !IsDocumentationSourcePath(source) {
		return ""
	}
	u, err := url.Parse(value)
	if err == nil && u.Hostname() != "" && u.Scheme != "" {
		return SDKDocumentationReferenceRole
	}
	return ""
}

// ReferenceContext omits known metadata and SDK boilerplate from the useful
// address inventory. Ownership never suppresses an arbitrary host or a Firebase
// tenant: a library namespace alone says nothing about endpoint safety.
func ReferenceContext(value string, sdk bool) (omit bool, role string) {
	if IsLicenseReference(value, "") {
		return true, "License documentation reference"
	}
	parsed, _ := url.Parse(value)
	host := strings.ToLower(strings.TrimSuffix(value, "."))
	if parsed != nil && parsed.Hostname() != "" {
		host = strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return sdk, "Local address reference"
	}
	if host == "10.0.2.2" {
		return false, LocalEmulatorAddressRole
	}
	if host == "schemas.android.com" || host == "schemas.android.com:80" {
		return true, "Android XML namespace"
	}
	// Keep well-known documentation and namespace URLs as explicit context
	// references, including when they appear in app code. Query-bearing URLs,
	// custom ports, and non-documentation paths retain endpoint evidence.
	if role := documentationReferenceRole(host, parsedPath(parsed)); role != "" && noSensitiveDocumentationDecoration(parsed) {
		return false, role
	}
	if sdk {
		if role := sdkMetadataReference(host, parsed); role != "" && noSensitiveURLDecoration(parsed) {
			return true, role
		}
		switch host {
		case "bit.ly":
			// Firestore ships this fixed documentation redirect in an SDK
			// diagnostic. Other short URLs, and app-owned copies, retain their
			// endpoint status: shorteners can also carry payload links.
			if parsed != nil && parsed.Path == "/2XFpdma" && parsed.RawQuery == "" {
				return true, "SDK documentation reference"
			}
		case "console.firebase.google.com":
			return true, "SDK service or documentation reference"
		case "firebase.google.com", "www.firebase.com", "firebase.com":
			if parsed != nil && (parsed.Path == "" || parsed.Path == "/" || strings.HasPrefix(parsed.Path, "/docs") || strings.HasPrefix(parsed.Path, "/support")) {
				return true, "SDK documentation reference"
			}
		case "github.com":
			if parsed != nil && (strings.HasPrefix(parsed.Path, "/firebase/") || strings.HasPrefix(parsed.Path, "/google/")) &&
				!strings.Contains(parsed.Path, "/releases/") && !strings.Contains(parsed.Path, "/raw/") {
				return true, "SDK documentation reference"
			}
		case "www.googleapis.com":
			if parsed != nil && strings.HasPrefix(parsed.Path, "/auth/") {
				return true, "OAuth scope identifier"
			}
		case "plus.google.com":
			if parsed != nil && (parsed.Path == "" || parsed.Path == "/" || strings.HasPrefix(parsed.Path, "/circles/")) {
				return true, "Legacy SDK service reference"
			}
		}
	}
	if parsed != nil && parsed.Hostname() != "" {
		if IsKnownStaticAssetURL(value) {
			return false, "Static asset reference"
		}
	}
	return false, ReferenceOnlyNetworkRole(value)
}

func parsedPath(parsed *url.URL) string {
	if parsed == nil {
		return ""
	}
	return parsed.EscapedPath()
}

func noSensitiveURLDecoration(parsed *url.URL) bool {
	if parsed == nil {
		return true
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	if parsed.Scheme != "" && parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	return parsed.Port() == "" || parsed.Scheme == "http" && parsed.Port() == "80" || parsed.Scheme == "https" && parsed.Port() == "443"
}

func noSensitiveDocumentationDecoration(parsed *url.URL) bool {
	if parsed == nil {
		return true
	}
	copy := *parsed
	copy.Fragment, copy.RawFragment = "", ""
	return noSensitiveURLDecoration(&copy)
}

// sdkMetadataReference recognizes fixed namespace, documentation and example
// constants shipped by media/XML SDKs. This is deliberately narrower than an
// SDK host allowlist: arbitrary endpoints and downloadable releases stay in the
// inventory, including endpoints embedded in a classified library.
func sdkMetadataReference(host string, parsed *url.URL) string {
	urlPath := ""
	if parsed != nil && parsed.Hostname() != "" {
		urlPath = strings.ToLower(parsed.Path)
	}
	switch host {
	case "com.thoughtworks.xstream":
		return "Java package identifier"
	case "default.url", "www.example.com", "www.dom.com":
		return "SDK example or placeholder reference"
	case "null@null.xml":
		return "XML serializer placeholder address"
	case "www.w3.org":
		yearNamespace := len(urlPath) >= 6 && urlPath[0] == '/' && urlPath[5] == '/' &&
			(urlPath[1:3] == "19" || urlPath[1:3] == "20") && urlPath[3] >= '0' && urlPath[3] <= '9' && urlPath[4] >= '0' && urlPath[4] <= '9'
		if urlPath == "" || yearNamespace || strings.HasPrefix(urlPath, "/xml/") || strings.HasPrefix(urlPath, "/ns/") || strings.HasPrefix(urlPath, "/tr/") {
			return "XML namespace or specification reference"
		}
	case "xml.org", "xmlpull.org", "www.xmlpull.org":
		return "XML namespace or specification reference"
	case "dashif.org":
		if urlPath == "" || urlPath == "/thumbnail_tile" || strings.HasPrefix(urlPath, "/guidelines/") || strings.HasPrefix(urlPath, "/identifiers/") {
			return "Media metadata namespace"
		}
	case "apache.org", "www.apache.org":
		if urlPath == "" || strings.HasPrefix(urlPath, "/licenses/") || strings.HasPrefix(urlPath, "/xml/") {
			return "SDK license or XML specification reference"
		}
	case "manual.sensorsdata.cn":
		return "SDK documentation reference"
	case "en.wikipedia.org":
		if urlPath == "" || strings.HasPrefix(urlPath, "/wiki/") {
			return "SDK documentation reference"
		}
	case "g.co":
		if urlPath == "" || strings.HasPrefix(urlPath, "/dev/") {
			return "SDK documentation reference"
		}
	case "github.com":
		if (urlPath == "" || urlPath == "/" || strings.HasPrefix(urlPath, "/google/exoplayer") || strings.HasPrefix(urlPath, "/androidx/media") || strings.HasPrefix(urlPath, "/x-stream/") || strings.HasPrefix(urlPath, "/sensorsdata/")) &&
			!strings.Contains(urlPath, "/releases/") && !strings.Contains(urlPath, "/raw/") {
			return "SDK documentation reference"
		}
	}
	return ""
}

// IsKnownStaticAssetURL recognizes a bounded icon-service request, not a host
// allowlist. The root icons8 endpoint puts its image format in the query, so
// extension-only checks miss ordinary HTML <img src> references. Arbitrary
// paths, extra data parameters and other services retain their endpoint role.
func IsKnownStaticAssetURL(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") ||
		!strings.EqualFold(parsed.Hostname(), "img.icons8.com") || parsed.User != nil ||
		(parsed.Port() != "" && parsed.Port() != "443") {
		return false
	}
	if parsed.RawQuery == "" {
		switch strings.ToLower(path.Ext(parsed.Path)) {
		case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico":
			return true
		}
		return false
	}
	if parsed.Path != "/" && parsed.Path != "" {
		return false
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil || len(query) != 3 {
		return false
	}
	for key, values := range query {
		if (key != "id" && key != "size" && key != "format") || len(values) != 1 {
			return false
		}
	}
	size, err := strconv.Atoi(query.Get("size"))
	if err != nil || size < 1 || size > 4096 {
		return false
	}
	id := query.Get("id")
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	switch query.Get("format") {
	case "png", "jpg", "jpeg", "gif", "webp", "svg", "ico":
		return true
	}
	return false
}
