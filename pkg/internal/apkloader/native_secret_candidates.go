package apkloader

import (
	"regexp"
	"strings"
)

var (
	// Match actual conversion specifiers or template slots, not arbitrary
	// punctuation. In particular, '%' by itself is valid in some secret values.
	nativeFormatSlot   = regexp.MustCompile(`%(?:%|\([A-Za-z_][A-Za-z0-9_]*\)[a-zA-Z]|(?:[1-9][0-9]*\$)?[-+#0 ']*(?:[0-9]+|\*)?(?:\.(?:[0-9]+|\*))?(?:hh|ll|[hljztL])?[diouxXeEfgGacspn@])`)
	nativeTemplateSlot = regexp.MustCompile(`\{[A-Za-z0-9_][A-Za-z0-9_.-]*\}|^\[[A-Za-z_][A-Za-z0-9_.-]*\]$|^\$[A-Za-z_][A-Za-z0-9_]*$|^[:@][A-Za-z_][A-Za-z0-9_.-]*$|^\?[0-9]*$`)
	// Structural forms of linker, JNI and demangled C++ symbols, even in
	// binaries whose string-table metadata cannot be recovered.
	nativeCodeSymbol      = regexp.MustCompile(`^(?:(?:_?_Z|_R)[0-9A-Z][A-Za-z0-9_.$]*|Java_[A-Za-z0-9_]+|\?[A-Za-z_][^\s]*@@[^\s]+|[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_~][A-Za-z0-9_]*)(?:::|\(|$))`)
	nativeAssignment      = regexp.MustCompile(`(?i)^(?:export\s+)?["']?([a-z_][a-z0-9_.-]*)["']?\s*[:=]\s*(.*)$`)
	nativeCredentialLabel = regexp.MustCompile(`(?i)(?:api[_.-]?key|(?:access|private|secret|signing)[_.-]?key|secret|token|password|passwd|passphrase|pwd|credential|authorization)$`)
	nativeQueryParam      = regexp.MustCompile(`[?&][A-Za-z_][A-Za-z0-9_.-]*=`)
)

// nativeSecretAssignment extracts a literal RHS from a credential assignment.
// The boolean distinguishes a non-literal assignment (e.g. a placeholder or
// query fragment) from a bare candidate so the label cannot score as the value.
func nativeSecretAssignment(text string) (key, value string, assignment bool) {
	if !strings.ContainsAny(text, ":=") {
		return "", text, false
	}
	parts := nativeAssignment.FindStringSubmatch(text)
	if parts == nil {
		return "", text, false
	}
	key, value = parts[1], parts[2]
	label := nativeCredentialLabel.FindStringIndex(key)
	if label == nil || label[0] != 0 && !strings.ContainsRune("_.-", rune(key[label[0]-1])) &&
		(key[label[0]] < 'A' || key[label[0]] > 'Z') {
		return "", text, false
	}
	if strings.HasPrefix(strings.ToLower(value), "bearer ") && strings.HasSuffix(strings.ToLower(key), "authorization") {
		value = strings.TrimSpace(value[len("bearer "):])
	}
	value = strings.TrimSpace(strings.TrimRight(value, ",;"))
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'' || value[0] == '`') && value[0] == value[len(value)-1] {
		value = strings.TrimSpace(value[1 : len(value)-1])
	}
	if strings.ContainsAny(value, "\"'` \t") || nativeQueryParam.MatchString(value) {
		return key, "", true
	}
	return key, value, true
}

var nativeStandaloneIdentifier = regexp.MustCompile(`^(?:(?:m_|s_|g_|k_|p_|f_|b_)[A-Z][A-Za-z0-9_]*|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|L[A-Za-z0-9_$]+(?:/[A-Za-z0-9_$]+)+;|\([^()]*\)(?:V|\[*[ZBSCIJFD]|\[*L[A-Za-z0-9_$/]+;))$`)

func nativeSecretNoise(value string) bool {
	return strings.HasPrefix(value, "@string/") || strings.HasPrefix(value, "@android:") ||
		nativeCodeSymbol.MatchString(value) ||
		strings.Contains(value, "%") && nativeFormatSlot.MatchString(value) ||
		strings.ContainsAny(value, "{$[:@?") && nativeTemplateSlot.MatchString(value) ||
		strings.HasPrefix(value, "?") && nativeQueryParam.MatchString(value) ||
		strings.HasPrefix(value, "&") && strings.HasSuffix(value, "=") && nativeQueryParam.MatchString(value) ||
		strings.Contains(value, "{}")
}
