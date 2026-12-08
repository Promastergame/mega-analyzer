package networkrefs

import "strings"

// ambiguousTLDs are valid DNS suffixes that also read as code identifiers:
// a Kotlin property (p.name), a system property (ro.miui.ui.version.name) or
// a member access (app.dev) token-ends with the same suffix. Bare tokens on
// these TLDs are accepted only when they survive the code-identifier filters
// below; unambiguous TLDs are unaffected.
var ambiguousTLDs = map[string]bool{
	"name": true, "app": true, "dev": true, "pro": true,
	"id": true, "so": true, "sh": true, "zip": true,
}

// syspropPrefixes are Android/Linux system-property namespaces — always
// identifiers, never hosts, regardless of the suffix they end with.
var syspropPrefixes = map[string]bool{
	"ro": true, "persist": true, "sys": true, "dalvik": true,
	"vendor": true, "android": true, "debug": true, "service": true,
}

// IsRecoveredHostname accepts common DNS suffixes and RFC-style ASCII labels.
// Package names with invented suffixes remain strings, not network indicators.
func IsRecoveredHostname(value string) bool {
	if len(value) < 4 || len(value) > 253 {
		return false
	}
	parts := strings.Split(strings.ToLower(value), ".")
	if len(parts) < 2 {
		return false
	}
	// Keep this allowlist broad enough for both ordinary and high-risk hosts.
	// It deliberately excludes arbitrary words such as `jpg`, which commonly
	// appear after `http://www.` in compressed dictionaries and license text.
	const commonTLDs = " com org net io gov edu mil int app dev run info biz name pro xyz top online site club cloud shop store live me co uk ru su de nl fr us ca au cn jp tv cc ws mobi cfd cyou in ai tech google tk ml ga cf gq buzz work click link surf rest icu cam monster quest sbs onion bit i2p evil mom space example "
	tld := parts[len(parts)-1]
	if !strings.Contains(commonTLDs, " "+tld+" ") {
		return false
	}
	if ambiguousTLDs[tld] {
		// System-property namespace: ro.build.version, persist.sys.*, ...
		if syspropPrefixes[parts[0]] {
			return false
		}
		// A single-character label directly before the TLD is a member/property
		// access (p.name), not a DNS subdomain.
		if len(parts[len(parts)-2]) <= 1 {
			return false
		}
	}
	for _, label := range parts {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
