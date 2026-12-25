// Package rootsignal recognizes static Android root-detection evidence.
package rootsignal

import "strings"

// CheckSU recognizes a check for the su tool, not a prefix of checksum,
// checkSuccess or checkSubGlyph. Keep the original casing for token boundaries.
func CheckSU(name string) bool {
	return checkSU(name, strings.ToLower(name))
}

func checkSU(name, lower string) bool {
	for _, marker := range []string{"checksu", "check_su", "issu", "is_su", "hassu", "has_su", "detectsu", "detect_su"} {
		if methodPhrase(name, lower, marker) {
			return true
		}
	}
	return false
}

// MethodName recognizes explicit root-detection names rather than matching
// arbitrary substrings such as "su" in "consume" or "root" in "rootView".
func MethodName(name string) bool {
	lower := strings.ToLower(name)
	if checkSU(name, lower) {
		return true
	}
	for _, marker := range []string{
		"rooted", "isrooted", "is_rooted", "isdevicerooted", "is_device_rooted",
		"checkroot", "check_root", "detectroot", "detect_root", "rootdetect", "root_detect", "rootcheck", "root_check",
		"checksuperuser", "check_superuser", "checkforsu", "checkforroot", "hasrootaccess",
		"hassu", "detectsu", "suexists", "ismagiskpresent", "checkbusybox",
	} {
		if methodPhrase(name, lower, marker) {
			return true
		}
	}
	return false
}

func methodPhrase(name, lower, phrase string) bool {
	// Offsets into lower must also index the original symbol bytes.
	if len(lower) != len(name) {
		return false
	}
	for from := 0; from < len(lower); {
		i := strings.Index(lower[from:], phrase)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(phrase)
		if wordBoundary(name, start) && wordBoundary(name, end) {
			return true
		}
		from = end
	}
	return false
}

func wordBoundary(s string, i int) bool {
	if i == 0 || i == len(s) || !wordByte(s[i-1]) || !wordByte(s[i]) {
		return true
	}
	// lower-to-upper or acronym-to-word (checkSUAccess).
	return upper(s[i]) && (!upper(s[i-1]) || i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z')
}

func upper(b byte) bool { return b >= 'A' && b <= 'Z' }

func wordByte(b byte) bool {
	return upper(b) || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b >= 0x80
}

// LiteralIndex matches a root path or command at a token boundary. For the
// generic "/su" suffix, permit a preceding directory name but not trailing
// path characters (e.g. /system/bin/success and /assets/su/icons).
// The input and marker should already be lowercase.
func LiteralIndex(value, marker string) int {
	pathByte := func(b byte) bool {
		return wordByte(b) || b == '_' || b == '-' || b == '.' || b == '/' || b == '\\'
	}
	for from := 0; from < len(value); {
		i := strings.Index(value[from:], marker)
		if i < 0 {
			return -1
		}
		start := from + i
		end := start + len(marker)
		leftOK := start == 0 || marker == "/su" || marker == "su -c" && value[start-1] == '/' || !pathByte(value[start-1])
		if leftOK && (end == len(value) || !pathByte(value[end])) {
			return start
		}
		from = end
	}
	return -1
}
