package sastrules

import (
	"regexp"
	"strings"
)

const (
	googleAPIKeyRuleID = "secret_google_api_key"
	firebaseURLRuleID  = "secret_firebase_db_url"
)

var googleAPIKeyLiteral = regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)

func isStructuredLiteralRule(ruleID string) bool {
	return ruleID == googleAPIKeyRuleID || ruleID == firebaseURLRuleID
}

// setLiteralEvidence separates the exact matched literal from the source
// excerpt. Neither is part of the finding title. Redact Google API keys in
// both fields so copying a report does not expose the full key by default.
func setLiteralEvidence(m *Match, data []byte, loc []int, offsets []int) {
	if !isStructuredLiteralRule(m.RuleID) {
		return
	}
	redact := func(s string) string {
		return googleAPIKeyLiteral.ReplaceAllStringFunc(s, func(key string) string { return key[:8] + "…" })
	}
	start, end := offsets[m.Line-1], len(data)
	if m.Line < len(offsets) {
		end = offsets[m.Line] - 1
	}
	m.MatchedValue = redact(strings.TrimRight(string(data[loc[0]:loc[1]]), " \t\r\n\"'<>/?#"))
	// Keep the snippet on the same line and bound the visible source around
	// the hit, even when a resource file is minified onto one line.
	left, right := max(start, loc[0]-64), min(end, loc[1]+64)
	excerpt := redact(sanitizeSnippet(data[left:right]))
	if left > start {
		excerpt = "…" + excerpt
	}
	if right < end {
		excerpt += "…"
	}
	m.Snippet = strings.ToValidUTF8(excerpt, "�")
}
