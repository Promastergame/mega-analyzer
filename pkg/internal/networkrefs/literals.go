package networkrefs

import (
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var literalURLPattern = regexp.MustCompile(`(?i)(?:https?|wss?|mqtts?|grpcs?)://[^\s<>"'()\\]+`)

// LiteralURLs is for parsed code literals and recovered plaintext, not an
// arbitrary binary strings pass. It records addresses independently of risk.
func LiteralURLs(value string) []string {
	value = strings.ReplaceAll(value, `\/`, `/`)
	var values []string
	for _, loc := range literalURLPattern.FindAllStringIndex(value, 256) {
		if IsXMLMetadataURL([]byte(value), loc[0]) {
			continue
		}
		candidate := TrimTrailingURLPunct(strings.TrimRight(value[loc[0]:loc[1]], ".,;"))
		parsed, err := url.Parse(candidate)
		if err != nil {
			continue
		}
		host := strings.ToLower(parsed.Hostname())
		if net.ParseIP(host) == nil && !IsURLHostname(host) {
			continue
		}
		values = append(values, candidate)
	}
	return values
}

// TrimTrailingURLPunct drops trailing punctuation runes (including
// fullwidth forms such as ） that CJK comments glue onto URLs) so a URL in
// prose is not reported with the sentence's closing bracket attached.
func TrimTrailingURLPunct(value string) string {
	for len(value) > 0 {
		r, size := utf8.DecodeLastRuneInString(value)
		if r == utf8.RuneError {
			break
		}
		if !unicode.In(r, unicode.Pe, unicode.Pf) && !strings.ContainsRune("。、！？：；·…‥〜～", r) {
			break
		}
		value = value[:len(value)-size]
	}
	return value
}

// An explicit URL in parsed code has more context than a bare dotted token.
// Validate DNS syntax without limiting legitimate country-code TLDs to the
// conservative bare-string allowlist. Resource extensions remain dictionary
// residue rather than DNS suffixes.
func IsURLHostname(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if IsRecoveredHostname(host) {
		return true
	}
	if len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	switch tld {
	case "jpg", "jpeg", "png", "gif", "svg", "webp", "ico", "js", "css", "json", "xml", "html", "htm", "txt", "pdf", "woff", "ttf", "smali", "dex", "class":
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	if !strings.HasPrefix(tld, "xn--") {
		for _, c := range []byte(tld) {
			if c < 'a' || c > 'z' {
				return false
			}
		}
	}
	return true
}

// A static compression dictionary is source data, even when the compiler
// represents it as a large string constant in an otherwise parsed class.
func IsCompressionDictionaryPath(path string) bool {
	path = strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	for _, marker := range []string{"org/brotli/dec/dictionary", "org/brotli/dec/transform"} {
		_, suffix, found := strings.Cut(path, marker)
		if found && (strings.HasPrefix(suffix, "$") || suffix == ".smali" || suffix == ".java") {
			return true
		}
	}
	return false
}
