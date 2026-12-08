package networkrefs

import (
	"net/url"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// RecoveredReferenceRole classifies an exact recovered URL calculation, not a
// runtime request. Existing fixed-reference policies and explicit URL-use roles
// remain authoritative. A selected return is unnecessary to inventory a concrete
// URL candidate calculated before an unknown effect.
func RecoveredReferenceRole(ref types.NetworkReference) string {
	if !ref.Recovered && ref.Role == "" {
		return ""
	}
	if omit, role := ReferenceContext(ref.URL, false); omit || role != "" {
		return role
	}
	if ref.Role != "" {
		return ref.Role
	}
	if !ref.Recovered {
		return ""
	}
	u, err := url.Parse(ref.URL)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return ""
	}
	if strings.HasPrefix(ref.Source, "static_asset_decryption:") {
		// A URL in recovered HTML can be a stylesheet, image or other page
		// dependency. Its bytes alone do not establish a command channel.
		return "Static asset reference"
	}
	if !strings.HasPrefix(ref.Source, "pure_static_call:") && !strings.HasPrefix(ref.Source, "pure_static_prefix:") {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "ws", "wss":
		return "Configuration endpoint candidate"
	case "http", "https":
		if (u.Path == "" || u.Path == "/") && u.RawQuery == "" && !u.ForceQuery &&
			(u.Port() == "" || u.Scheme == "http" && u.Port() == "80" || u.Scheme == "https" && u.Port() == "443") {
			return "Web reference from configuration"
		}
		return "Configuration endpoint candidate"
	}
	return ""
}
