package pipeline

import (
	"sort"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/rules"
)

func strongerRuleWitness(a, b rules.RuleEvaluationResult) bool {
	if x, y := dataflowSeverityRank(a.Severity), dataflowSeverityRank(b.Severity); x != y {
		return x > y
	}
	if a.Confidence != b.Confidence {
		return a.Confidence > b.Confidence
	}
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	return a.MatchedFile < b.MatchedFile
}

// Group only identical source witnesses. Manifest permissions are shared by
// the whole application and cannot independently demonstrate data use.
func clipboardSites(r rules.RuleEvaluationResult) string {
	var sites []string
	var write, listen bool
	for _, e := range r.Evidence {
		if e.Negated {
			return ""
		}
		switch e.Type {
		case "permission":
			continue
		case "api_call":
			switch e.Expected {
			case "ClipboardManager":
			case "setPrimaryClip":
				write = true
			case "addPrimaryClipChangedListener":
				listen = true
			default:
				return ""
			}
			sites = append(sites, r.MatchedFile+"|"+e.Source.File+"|"+strconv.Itoa(e.Source.Line)+"|"+e.Source.Class+"|"+e.Source.Method+"|"+e.Expected+"|"+e.Source.Snippet)
		default:
			return ""
		}
	}
	if !write || !listen {
		return ""
	}
	sort.Strings(sites)
	return strings.Join(sites, "\x00")
}

func consolidateCapabilities(in []rules.RuleEvaluationResult) []rules.RuleEvaluationResult {
	groups := map[string]int{}
	out := make([]rules.RuleEvaluationResult, 0, len(in))
	for _, r := range in {
		if customTabAppearanceOnly(r) {
			r.RuleName = "Custom browser tab appearance"
			r.Message = "Browser toolbar configuration is present. The destination and handling of credentials require separate review."
			r.FindingKind, r.Severity, r.Score = "inventory", "info", 0
		}
		sites := clipboardSites(r)
		if sites != "" {
			r.RuleName = "Clipboard monitoring and write capability"
			r.Message = "Clipboard listener and write APIs are present. Address recognition and substitution have not been established."
			r.NextChecks = append(r.NextChecks, "Review the listener, value transformation and write destination together.")
			r.FindingKind, r.Severity, r.Score = "inventory", "info", 0
			r.Confidence = min(r.Confidence, 0.5)
			if j, ok := groups[sites]; ok {
				prev := &out[j]
				prev.SupportingRules = append(prev.SupportingRules, r.RuleID)
				prev.SupportingRules = append(prev.SupportingRules, r.SupportingRules...)
				for _, e := range r.Evidence {
					if e.Type == "permission" {
						prev.Evidence = append(prev.Evidence, e)
					}
				}
				continue
			}
			groups[sites] = len(out)
		}
		out = append(out, r)
	}
	return out
}

func customTabAppearanceOnly(r rules.RuleEvaluationResult) bool {
	var tab, color bool
	for _, e := range r.Evidence {
		if e.Negated {
			return false
		}
		if e.Type == "permission" {
			continue
		}
		if e.Type != "api_call" {
			return false
		}
		switch e.Expected {
		case "CustomTabsIntent":
			tab = true
		case "setToolbarColor":
			color = true
		default:
			return false
		}
	}
	return tab && color
}
