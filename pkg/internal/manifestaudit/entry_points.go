package manifestaudit

import (
	"fmt"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
)

// DeepLinkEntry preserves one custom VIEW scheme and its owning filter.
// Android pools data attributes within a filter; the lists deliberately avoid
// inventing one-to-one host/path pairs from separate <data> declarations.
type DeepLinkEntry struct {
	Component    string   `json:"component"`
	Scheme       string   `json:"scheme"`
	Hosts        []string `json:"hosts,omitempty"`
	Paths        []string `json:"paths,omitempty"`
	PathPrefixes []string `json:"path_prefixes,omitempty"`
	PathPatterns []string `json:"path_patterns,omitempty"`
	Browsable    bool     `json:"browsable"`
	Exported     bool     `json:"exported"`
	Enabled      bool     `json:"enabled"`
	File         string   `json:"file,omitempty"`
	Line         int      `json:"line,omitempty"`
}

func customDeepLinkScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "", "http", "https", "content", "file", "mailto", "tel", "sms", "smsto", "mms", "mmsto", "geo", "package", "android_secret_code":
		return false
	}
	// Resource references and malformed schemes are not resolved URI schemes.
	for i, c := range scheme {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.')) {
			continue
		}
		return false
	}
	return true
}

func uniqueManifestValues(values []string) []string {
	var out []string
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func collectCustomDeepLinks(m *axml.Manifest) []DeepLinkEntry {
	var out []DeepLinkEntry
	for _, c := range m.Activities {
		for _, f := range c.IntentFilts {
			if !smsFilterAction(f, "android.intent.action.VIEW") {
				continue
			}
			browsable := false
			for _, category := range f.Categories {
				browsable = browsable || category == "android.intent.category.BROWSABLE"
			}
			for _, scheme := range uniqueManifestValues(f.DataScheme) {
				if !customDeepLinkScheme(scheme) {
					continue
				}
				out = append(out, DeepLinkEntry{Component: c.Name, Scheme: scheme,
					Hosts: uniqueManifestValues(f.DataHost), Paths: uniqueManifestValues(f.DataPath),
					PathPrefixes: uniqueManifestValues(f.DataPathPrefix), PathPatterns: uniqueManifestValues(f.DataPathPattern),
					Browsable: browsable, Exported: effectiveExported(c, KindActivity, EffectiveTargetSDK(m)),
					Enabled: c.Enabled == nil || *c.Enabled})
			}
		}
	}
	return out
}

func secretDialerCodeIssues(m *axml.Manifest) []Issue {
	var issues []Issue
	for _, c := range m.Receivers {
		if c.Enabled != nil && !*c.Enabled {
			continue
		}
		var codes []string
		for _, f := range c.IntentFilts {
			if !smsFilterAction(f, "android.provider.Telephony.SECRET_CODE") && !smsFilterAction(f, "android.telephony.action.SECRET_CODE") {
				continue
			}
			hasScheme := false
			for _, scheme := range f.DataScheme {
				hasScheme = hasScheme || scheme == "android_secret_code"
			}
			if !hasScheme {
				continue
			}
			for _, code := range f.DataHost {
				if code == "" || len(code) > 64 || strings.IndexFunc(code, func(c rune) bool { return c < '0' || c > '9' }) >= 0 {
					continue
				}
				codes = append(codes, "*#*#"+code+"#*#*")
			}
		}
		codes = uniqueManifestValues(codes)
		if len(codes) > 0 {
			issues = append(issues, Issue{ID: "manifest.secret_dialer_code", Title: "Secret dialer code: " + strings.Join(codes, ", "),
				Description: fmt.Sprintf("Receiver %s declares a secret-code intent filter for %s. This provides a dialer-triggered entry point; handler behavior and runtime delivery are not established.", c.Name, strings.Join(codes, ", ")),
				Severity:    SevMedium, Score: 5, Component: c.Name, ComponentKind: KindReceiver, Payload: strings.Join(codes, "\n")})
		}
	}
	return issues
}
