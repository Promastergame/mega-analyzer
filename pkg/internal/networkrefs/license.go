package networkrefs

import (
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// IsLicenseDocumentPath recognizes packaged legal text, including archive
// members and report line suffixes. Code/config files whose names merely
// contain "license" are not legal documents.
func IsLicenseDocumentPath(source string) bool {
	source = strings.ToLower(strings.ReplaceAll(source, "\\", "/"))
	if i := strings.LastIndexByte(source, ':'); i >= 0 {
		if _, err := strconv.Atoi(source[i+1:]); err == nil {
			source = source[:i]
		}
	}
	if i := strings.LastIndex(source, "!/"); i >= 0 {
		source = source[i+2:]
	}
	base := path.Base(source)
	legalName := strings.HasPrefix(base, "license") || strings.HasPrefix(base, "licence") || strings.HasPrefix(base, "notice")
	if !legalName {
		return false
	}
	// These directories conventionally contain free-form license/notice
	// documents, with or without an extension.
	if strings.HasPrefix(source, "meta-inf/") || strings.Contains(source, "/meta-inf/") {
		switch path.Ext(base) {
		case "", ".txt", ".md", ".html", ".htm":
			return true
		}
		if strings.HasPrefix(base, "license-") {
			if _, err := strconv.ParseFloat(strings.TrimPrefix(base, "license-"), 64); err == nil {
				return true
			}
		}
	}
	if strings.HasPrefix(source, "res/raw/") || strings.Contains(source, "/res/raw/") {
		return path.Ext(base) == ".txt"
	}
	return false
}

// IsLicenseReference applies to ordinary HTTP(S) legal links and their bare
// host inventory entries. Use exact hosts: gnu.org.attacker.tld, a URL with
// gnu.org as userinfo, and custom transports must retain endpoint evidence.
func IsLicenseReference(value, source string) bool {
	if IsLicenseDocumentPath(source) {
		return true
	}
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	host := value
	if err == nil && parsed.Hostname() != "" {
		if parsed.User != nil || (!strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https")) ||
			(parsed.Port() != "" && parsed.Port() != "80" && parsed.Port() != "443") {
			return false
		}
		host = parsed.Hostname()
	} else if h, p, err := net.SplitHostPort(value); err == nil {
		if p != "80" && p != "443" {
			return false
		}
		host = h
	}
	switch strings.ToLower(strings.TrimSuffix(host, ".")) {
	case "fsf.org", "www.fsf.org", "gnu.org", "www.gnu.org", "opensource.org", "www.opensource.org":
		return true
	}
	return false
}
