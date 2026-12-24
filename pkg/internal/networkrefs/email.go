package networkrefs

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const emailAddressPattern = `[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`

var (
	emailAddress      = regexp.MustCompile(emailAddressPattern)
	wholeEmailAddress = regexp.MustCompile(`^` + emailAddressPattern + `$`)
	// Match escaped backslashes before control escapes so a literal backslash
	// cannot introduce a control escape. Printable Unicode escapes are not
	// control residue and must not be erased.
	emailControlEscape = regexp.MustCompile(`\\\\|\\(?:[0abfnrtv]|(?:u00|x)(?:[0189][0-9a-fA-F]|7[fF]))`)
)

// ExtractEmailAddresses recognizes ASCII email tokens in plaintext or smali
// text. Escape spellings are handled before matching so their letters and
// digits cannot become part of a contact address.
func ExtractEmailAddresses(text string, limit int) []string {
	if limit <= 0 || !strings.ContainsRune(text, '@') {
		return nil
	}
	text = separateEmailControlEscapes(text)
	var emails []string
	for len(emails) < limit {
		span := emailAddress.FindStringIndex(text)
		if span == nil {
			break
		}
		value := text[span[0]:span[1]]
		if !IsSSHProtocolIdentifier(value) && !isAOSPTestCertificateEmail(value) {
			emails = append(emails, value)
		}
		text = text[span[1]:]
	}
	return emails
}

// NormalizeEmailAddress validates a single extracted contact. Do not splice
// across control bytes: they delimit addresses, not parts of an address.
func NormalizeEmailAddress(value string) string {
	value = strings.TrimFunc(separateEmailControlEscapes(value), func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
	if !wholeEmailAddress.MatchString(value) || IsSSHProtocolIdentifier(value) || isAOSPTestCertificateEmail(value) {
		return ""
	}
	return value
}

func separateEmailControlEscapes(value string) string {
	if !strings.ContainsRune(value, '\\') {
		return value
	}
	return emailControlEscape.ReplaceAllStringFunc(value, func(escape string) string {
		if escape == `\\` {
			return escape
		}
		return " "
	})
}

func isAOSPTestCertificateEmail(value string) bool {
	value = strings.ToLower(value)
	// Older extractors could drop the backslash from a leading Unicode
	// escape. Only treat these truncated forms as residue when checking the
	// fixed certificate identities; u0013user is otherwise a valid mailbox.
	for len(value) >= 5 && value[0] == 'u' {
		n, err := strconv.ParseUint(value[1:5], 16, 16)
		if err != nil || !unicode.IsControl(rune(n)) {
			break
		}
		value = value[5:]
	}
	switch value {
	case "android@android.com", "security@android.com", "android-build@google.com":
		return true
	}
	return false
}
