package sastrules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// RulesVersion tags the embedded rule sets plus the precision/observation
// gates (scanner.go, sdk_context.go). Bump whenever a pattern or a gate
// changes finding semantics (e.g. dex_dynamic_code_load no longer matching
// a bare PathClassLoader reference on the .super line, loader-subclass
// constructors demoted to observations), so the MobSF sidecar cache -
// keyed partly on this - cannot replay stale verdicts.
const RulesVersion = "2026-12-24"

// APIInventorySetName is the embedded rule set that catalogues Android
// API usage (MobSF "android_apis"). Its hits are an inventory of what
// the app can do, not vulnerabilities, so they must never flood the
// findings list one file at a time.
const APIInventorySetName = "android_apis"

// MaxFindingsPerRule caps how many per-file findings a single rule may
// contribute to the global report before the rest is aggregated into
// one "+N more files" line. Full detail always remains in the
// SAST_RULES.md / sast_rules.json sidecars.
const MaxFindingsPerRule = 5

// FindingEntry is one report-ready finding derived from raw matches.
type FindingEntry struct {
	Path          string
	Line          int
	Severity      Severity
	Reason        string
	Title         string
	Description   string
	MatchedValue  string
	SourceSnippet string
}

// secretTokenRe splits out long credential-shaped tokens for masking.
var secretTokenRe = regexp.MustCompile(`[A-Za-z0-9_\-]{16,}`)

// maskSecretPreview masks long credential-shaped tokens so the report shows
// the shape of the secret (AIzaCyG5w…, AKIAIOSF…) without the secret itself.
func maskSecretPreview(snippet string) string {
	if snippet == "" {
		return snippet
	}
	masked := secretTokenRe.ReplaceAllStringFunc(snippet, func(tok string) string {
		if len(tok) < 16 {
			return tok
		}
		return tok[:8] + "…"
	})
	if len(masked) > 96 {
		masked = masked[:96] + "…"
	}
	return masked
}

// findingReason renders a legacy reason line for rules without structured
// evidence. Other secret rules still include a masked preview here.
func findingReason(m *Match) string {
	reason := fmt.Sprintf("[%s] %s", m.RuleID, m.Title)
	if strings.HasPrefix(m.RuleID, "secret_") && m.Line > 0 && m.Snippet != "" {
		reason = fmt.Sprintf("%s (line %d: %s)", reason, m.Line, maskSecretPreview(m.Snippet))
	} else if m.Line > 0 {
		reason = fmt.Sprintf("%s (%s:%d)", reason, m.File, m.Line)
	}
	return reason
}

// SummarizeFindings converts raw matches into report findings with
// noise controls:
//
//   - the android_apis inventory collapses into a single INFO line;
//   - every other rule contributes at most MaxFindingsPerRule per-file
//     findings plus one aggregate entry for the overflow.
func SummarizeFindings(rep *Report) []FindingEntry {
	if rep == nil || len(rep.Matches) == 0 {
		return nil
	}
	var out []FindingEntry
	perRule := map[string]int{}
	overflowRep := map[string]*Match{}
	overflowN := map[string]int{}
	apiHits := 0
	apiRules := map[string]bool{}
	apiFiles := map[string]bool{}
	for i := range rep.Matches {
		m := &rep.Matches[i]
		if m.ObservationReason != "" {
			continue
		}
		if m.RuleSet == APIInventorySetName {
			apiHits++
			apiRules[m.RuleID] = true
			apiFiles[m.File] = true
			continue
		}
		perRule[m.RuleID]++
		if perRule[m.RuleID] <= MaxFindingsPerRule {
			entry := FindingEntry{Path: m.File, Line: m.Line, Severity: m.Severity}
			switch {
			case isStructuredLiteralRule(m.RuleID):
				entry.Reason = fmt.Sprintf("[%s] %s", m.RuleID, m.Title)
				entry.Title, entry.Description = m.Title, m.Description
				entry.MatchedValue, entry.SourceSnippet = m.MatchedValue, m.Snippet
			case m.RuleID == integrityVerifierRuleID:
				entry.Reason = fmt.Sprintf("[%s] %s", m.RuleID, m.Title)
				entry.Title, entry.Description, entry.SourceSnippet = m.Title, m.Reference, m.Snippet
			default:
				entry.Reason = findingReason(m)
			}
			out = append(out, entry)
			continue
		}
		overflowN[m.RuleID]++
		if overflowRep[m.RuleID] == nil {
			overflowRep[m.RuleID] = m
		}
	}
	ids := make([]string, 0, len(overflowRep))
	for id := range overflowRep {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		m := overflowRep[id]
		out = append(out, FindingEntry{
			Path:     "mobsf/SAST_RULES.md",
			Severity: m.Severity,
			Reason:   fmt.Sprintf("[%s] %s — +%d more file(s), see sidecar", id, m.Title, overflowN[id]),
		})
	}
	if apiHits > 0 {
		out = append(out, FindingEntry{
			Path:     "mobsf/SAST_RULES.md",
			Severity: SevInfo,
			Reason:   fmt.Sprintf("API usage inventory: %d Android API categories across %d files (%d hits) — aggregated, see sidecar", len(apiRules), len(apiFiles), apiHits),
		})
	}
	return out
}
