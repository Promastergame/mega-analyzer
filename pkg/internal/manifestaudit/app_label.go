// app_label.go resolves the application label out of resources.arsc and
// audits it for Unicode masking.
//
// Malware labels itself after legitimate apps ("Virus Buster" mimicking an
// antivirus) and hides the deception inside the label string: invisible
// separators (U+FE00 variation selectors, U+034F combining grapheme joiner)
// split plain-text signatures, and same-looking Cyrillic letters replace
// Latin ones ("Bustеr" with U+0435). The label lives in resources.arsc, not
// in the manifest text — the manifest only carries "@string/app_name" — so
// the audit must resolve the reference before it can inspect anything.
package manifestaudit

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode"

	"mega-analyzer/pkg/internal/apkloader/axml"
)

// resolveAppLabel returns the application label as the launcher would show
// it: a literal label passes through, a "@type/name" reference resolves
// against resources.arsc. The audit target is usually the extracted
// directory (resources.arsc sits at its root); a direct APK path works too.
func resolveAppLabel(target string, m *axml.Manifest) string {
	return ResolveAppLabel(target, m.Application.Label)
}

// ResolveAppLabel resolves a literal or @type/name label against extracted resources.
// Unresolved references are retained for review.
func ResolveAppLabel(target, label string) string {
	label = strings.TrimSpace(label)
	if label == "" || !strings.HasPrefix(label, "@") {
		return label
	}
	ref := strings.TrimPrefix(label, "@")
	typ, name, found := strings.Cut(ref, "/")
	if !found || typ == "" || name == "" {
		return label
	}
	candidates := []string{target}
	if info, err := filepath.Glob(filepath.Join(target, "resources.arsc")); err == nil && len(info) > 0 {
		candidates = []string{info[0], target}
	}
	for _, candidate := range candidates {
		table, err := axml.ParseARSCFile(candidate)
		if err != nil {
			continue
		}
		if resolved := table.ResolveByName(typ, name); resolved != "" {
			return resolved
		}
	}
	return label
}

// annotateLabel renders the label with every masking codepoint made visible:
// invisible separators become ‹U+FE00› markers and Cyrillic homoglyphs carry
// their codepoint, so the analyst sees the deception without opening
// resources.arsc.
func annotateLabel(label string) string {
	var sb strings.Builder
	for _, r := range label {
		switch {
		case unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r):
			fmt.Fprintf(&sb, "‹U+%04X›", r)
		case unicode.Is(unicode.Cyrillic, r):
			fmt.Fprintf(&sb, "%c‹U+%04X Cyrillic›", r, r)
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// appLabelIssues audits the resolved label. Invisible separators and
// mixed-script homoglyphs are each their own issue: either one defeats
// plain-text label signatures on its own. Issue.Payload carries the
// annotated label so the evidence shows the decoded string and codepoints.
func appLabelIssues(label string) []Issue {
	if label == "" {
		return nil
	}
	var issues []Issue
	annotated := annotateLabel(label)

	invisible := 0
	examples := []string{}
	for _, r := range label {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			invisible++
			if len(examples) < 3 {
				examples = append(examples, fmt.Sprintf("U+%04X", r))
			}
		}
	}
	if invisible > 0 {
		issues = append(issues, Issue{
			ID:    "app_label_invisible_unicode",
			Title: "Application label uses invisible Unicode separators",
			Description: fmt.Sprintf(
				"The resolved app label contains %d invisible formatting/mark codepoint(s) (%s). Invisible characters split plain-text label signatures; the visible label may differ from the string a user or a signature sees. Resolved label: %s",
				invisible, strings.Join(examples, ", "), annotated),
			Payload:  "Resolved @string/app_name → " + annotated,
			Severity: SevHigh,
		})
	}

	if runs := mixedScriptRuns(label); len(runs) > 0 {
		issues = append(issues, Issue{
			ID:    "app_label_mixed_script",
			Title: "Application label mixes scripts inside one word",
			Description: fmt.Sprintf(
				"The resolved app label mixes Latin and Cyrillic letters inside the same word (%s). Same-looking letters from another script are a homoglyph masking technique. Resolved label: %s",
				strings.Join(runs, ", "), annotated),
			Payload:  "Resolved @string/app_name → " + annotated,
			Severity: SevHigh,
		})
	}
	return issues
}

// mixedScriptRuns reports letter runs (after stripping invisible codepoints)
// that contain letters from more than one script — the homoglyph shape. Only
// the Latin/Cyrillic pair is flagged: it is the pair that visually collides.
func mixedScriptRuns(label string) []string {
	clean := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			return -1
		}
		return r
	}, label)

	var runs []string
	var current strings.Builder
	hasLatin, hasCyrillic := false, false
	flush := func() {
		word := current.String()
		if hasLatin && hasCyrillic && len(runs) < 5 {
			runs = append(runs, word)
		}
		current.Reset()
		hasLatin, hasCyrillic = false, false
	}
	for _, r := range clean {
		if !unicode.IsLetter(r) {
			flush()
			continue
		}
		current.WriteRune(r)
		switch {
		case unicode.Is(unicode.Latin, r):
			hasLatin = true
		case unicode.Is(unicode.Cyrillic, r):
			hasCyrillic = true
		}
	}
	flush()
	return runs
}

// intentPriorityIssues flags intent filters whose android:priority is >= 999.
// High priority lets a receiver outrank other apps' handlers for the same
// broadcast or SMS pill — the classic hijack preset (MobSF flags >= 999; the
// absolute maximum 2147483647 is included).
func intentPriorityIssues(components map[string][]axml.Component) []Issue {
	var issues []Issue
	reported := map[string]bool{}
	kindOrder := []string{"receivers", "activities", "services"}
	for _, kind := range kindOrder {
		for _, c := range components[kind] {
			for _, filter := range c.IntentFilts {
				if filter.Priority < 999 {
					continue
				}
				key := c.Name
				if reported[key] {
					continue
				}
				reported[key] = true
				issues = append(issues, Issue{
					ID:    "app_high_intent_priority",
					Title: fmt.Sprintf("High intent priority (%d) on %s", filter.Priority, c.Name),
					Description: fmt.Sprintf(
						"<intent-filter android:priority=%d on %s lets this component outrank other apps' handlers for the same intent (threshold >= 999). High priority on implicit broadcasts or SMS deliveries is a hijack preset; verify the receiver's action list and permissions.",
						filter.Priority, c.Name),
					Severity: SevMedium,
				})
				break // one issue per component
			}
		}
	}
	return issues
}
