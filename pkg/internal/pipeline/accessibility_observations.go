package pipeline

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/finding"
)

const accessibilityAPIRulePrefix = "legacy.accessibility_capability.api."

// dedupeAccessibilityObservations gives the legacy detectors' labels for one
// API site the same identity. A line is part of this identity: the general
// finding fingerprint intentionally ignores it, but distinct calls must stay
// separate even when a recovered DEX has only a generic evidence snippet.
func dedupeAccessibilityObservations(items []finding.Finding) []finding.Finding {
	out := make([]finding.Finding, 0, len(items))
	bySite := make(map[string]int)
	aliases := make(map[string]string)
	dispatchSites := make(map[string]bool)
	for _, item := range items {
		family, _ := accessibilityObservationAPI(item)
		if location, ok := accessibilityObservationSite(item); ok && family == "dispatchgesture" {
			dispatchSites[location.File+"\x00"+strconv.Itoa(location.Line)] = true
		}
	}
	for _, item := range items {
		family, title := accessibilityObservationAPI(item)
		location, ok := accessibilityObservationSite(item)
		// The older gesture detector replaced the API name with a cumulative
		// fraud label after several hits. Attribute that alias only when a
		// separate detector identifies dispatchGesture at the exact same site.
		if family == "" && ok && item.Kind == finding.KindInventory &&
			strings.HasPrefix(item.RuleID, "legacy.accessibility_capability.") &&
			strings.Contains(strings.ToLower(item.Title), "multiple click simulations") &&
			dispatchSites[location.File+"\x00"+strconv.Itoa(location.Line)] {
			family, title = "dispatchgesture", "dispatchGesture"
		}
		if family == "" || !ok {
			out = append(out, item)
			continue
		}
		oldID, oldFingerprint := item.ID, item.Fingerprint
		item.RuleID = accessibilityAPIRulePrefix + family
		item.Title = title + " API reference"
		item.Fingerprint = finding.Fingerprint(item.RuleID, finding.Location{File: location.File}, "api-site-line:"+strconv.Itoa(location.Line))
		item.ID = item.Fingerprint
		item.Locations = []finding.Location{location}
		item.Occurrences = 1
		for _, old := range []string{oldID, oldFingerprint} {
			if old != "" {
				aliases[old] = item.ID
			}
		}
		if index, exists := bySite[item.Fingerprint]; exists {
			previous := out[index]
			best, other := previous, item
			if accessibilityObservationQuality(item) > accessibilityObservationQuality(previous) {
				best, other = item, previous
			}
			merged := finding.Dedupe([]finding.Finding{best, other})[0]
			merged.Locations = []finding.Location{richerNetworkCallLocation(best.Locations[0], other.Locations[0])}
			merged.Occurrences = 1 // detector aliases describe one source site
			out[index] = merged
			continue
		}
		bySite[item.Fingerprint] = len(out)
		out = append(out, item)
	}
	for i := range out {
		if len(out[i].SupportingFindings) == 0 {
			continue
		}
		refs := make([]string, 0, len(out[i].SupportingFindings))
		for _, ref := range out[i].SupportingFindings {
			if replacement, exists := aliases[ref]; exists {
				ref = replacement
			}
			if !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
		out[i].SupportingFindings = refs
	}
	return out
}

func accessibilityObservationSite(item finding.Finding) (finding.Location, bool) {
	if len(item.Locations) == 0 {
		return finding.Location{}, false
	}
	first := item.Locations[0]
	first.File = path.Clean(strings.ReplaceAll(strings.TrimSpace(first.File), "\\", "/"))
	if first.File == "." || first.Line <= 0 {
		return finding.Location{}, false
	}
	for _, location := range item.Locations[1:] {
		if path.Clean(strings.ReplaceAll(location.File, "\\", "/")) != first.File || location.Line != first.Line {
			return finding.Location{}, false // preserve correlations spanning sites
		}
		first = richerNetworkCallLocation(first, location)
	}
	return first, true
}

func accessibilityObservationAPI(item finding.Finding) (family, title string) {
	if item.Kind != finding.KindInventory || !strings.HasPrefix(item.RuleID, "legacy.accessibility_capability.") {
		return "", ""
	}
	label := strings.ToLower(item.Title)
	// Match API names with word boundaries so getWindows cannot match a
	// similarly named application method. The mapping deliberately excludes
	// broad gesture/overlay labels and manifest declarations.
	for _, api := range []struct{ family, title string }{
		{"getrootinactivewindow", "getRootInActiveWindow"},
		{"performglobalaction", "performGlobalAction"},
		{"dispatchgesture", "dispatchGesture"},
		{"mediaprojection", "MediaProjection"},
		{"getwindows", "getWindows"},
	} {
		for _, word := range strings.FieldsFunc(label, func(r rune) bool {
			return r < 'a' || r > 'z'
		}) {
			if word == api.family {
				return api.family, api.title
			}
		}
	}
	return "", ""
}

func accessibilityObservationQuality(item finding.Finding) float64 {
	quality := float64(dataflowSeverityRank(item.Severity))*100 + item.Confidence
	for _, evidence := range item.Evidence {
		if strings.Contains(evidence.Type, "api") && strings.Contains(evidence.Snippet, "->") {
			quality += 10 // prefer the concrete call's explanation over a string label
			break
		}
	}
	return quality
}
