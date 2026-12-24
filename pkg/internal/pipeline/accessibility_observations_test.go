package pipeline

import (
	"slices"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func accessibilityAliasFixture(title string, location finding.Location) finding.Finding {
	return finding.FromLegacy(finding.LegacyInput{
		RuleID: finding.RuleID("accessibility_capability", title), Detector: title,
		Kind: finding.KindInventory, Category: string(types.CategoryAccessibilityCapability),
		Title: title, Description: title, Severity: "info", Confidence: 0.4,
		EvidenceType: "string_match", Evidence: title, Location: location,
	})
}

func TestAccessibilityObservationsDeduplicateAPIAtExactSourceSite(t *testing.T) {
	location := finding.Location{File: "recovered/payload.dex#code/app/s.smali", Line: 2264}
	aliases := []finding.Finding{
		accessibilityAliasFixture("AccessibilityService API: getrootinactivewindow", location),
		accessibilityAliasFixture("getRootInActiveWindow API reference", location),
		accessibilityAliasFixture("Screen content access: getrootinactivewindow", location),
	}
	rich := &aliases[1]
	rich.Locations[0].Class, rich.Locations[0].Method = "app.s", "collect"
	rich.Confidence = 0.9
	rich.Evidence = []finding.Evidence{finding.NewEvidence("api_capability", "Exact invoke", "invoke-virtual {v0}, Landroid/accessibilityservice/AccessibilityService;->getRootInActiveWindow()Landroid/view/accessibility/AccessibilityNodeInfo;", rich.Locations[0])}
	rich.Explanation = &finding.Explanation{Status: "observation", Summary: "Concrete call; execution is unverified."}
	correlation := finding.FromLegacy(finding.LegacyInput{RuleID: "android.rat.fixture", Kind: finding.KindMalware,
		Title: "Correlation", Severity: "high", Location: location, Evidence: "correlation"})
	for _, alias := range aliases {
		correlation.SupportingFindings = append(correlation.SupportingFindings, alias.ID)
	}
	items := append(slices.Clone(aliases), correlation)
	got := normalizeBehaviorObservations(items)
	if len(got) != 2 {
		t.Fatalf("API aliases survived: %+v", got)
	}
	var api finding.Finding
	for _, item := range got {
		if strings.HasPrefix(item.RuleID, accessibilityAPIRulePrefix) {
			api = item
		}
	}
	if api.RuleID != accessibilityAPIRulePrefix+"getrootinactivewindow" || api.Occurrences != 1 ||
		api.Confidence != 0.9 || len(api.Evidence) != 3 || len(api.Provenance) != 3 ||
		len(api.Locations) != 1 || api.Locations[0].Method != "collect" || api.Explanation != rich.Explanation {
		t.Fatalf("merged API lost strongest assessment, precise site, or detector evidence: %+v", api)
	}
	for _, item := range got {
		if item.RuleID == correlation.RuleID && !slices.Equal(item.SupportingFindings, []string{api.ID}) {
			t.Fatalf("correlation still references removed aliases: %+v", item.SupportingFindings)
		}
	}
	for range 3 {
		got = normalizeBehaviorObservations(append(got, items...))
		if len(got) != 2 {
			t.Fatal("refresh resurrected detector aliases")
		}
		for _, item := range got {
			if item.RuleID == api.RuleID && (item.ID != api.ID || item.Occurrences != 1 || len(item.Provenance) != 3) {
				t.Fatalf("refresh changed API identity/count/provenance: %+v", item)
			}
		}
	}
}

func TestAccessibilityObservationsPreserveAPIFamiliesLocationsAndCorrelations(t *testing.T) {
	location := finding.Location{File: "payload.dex#code/app/s.smali", Line: 2264}
	for _, labels := range [][]string{
		{"AccessibilityService API: performglobalaction", "performGlobalAction API reference"},
		{"AccessibilityService API: dispatchgesture", "Gesture/click simulation: dispatchgesture", "Multiple click simulations — auto-click fraud or auto-grant"},
		{"MediaProjection API usage - screen/audio capture", "Screen capture: mediaprojection"},
	} {
		var items []finding.Finding
		for _, label := range labels {
			items = append(items, accessibilityAliasFixture(label, location))
		}
		if got := normalizeBehaviorObservations(items); len(got) != 1 || got[0].Occurrences != 1 {
			t.Fatalf("%v did not merge: %+v", labels, got)
		}
	}
	root := accessibilityAliasFixture("getRootInActiveWindow API reference", location)
	otherLine := accessibilityAliasFixture(root.Title, finding.Location{File: location.File, Line: location.Line + 1})
	otherFile := accessibilityAliasFixture(root.Title, finding.Location{File: "other.dex#code/app/s.smali", Line: location.Line})
	global := accessibilityAliasFixture("performGlobalAction API reference", location)
	unknownLine := accessibilityAliasFixture(root.Title, finding.Location{File: location.File})
	unknownAPI := accessibilityAliasFixture("AccessibilityService declared in manifest (informational)", location)
	unknownGesture := accessibilityAliasFixture("Multiple click simulations — auto-click fraud or auto-grant", location)
	actionable := root
	actionable.Kind, actionable.Severity = finding.KindMalware, "high"
	actionable.RuleID = "android.rat.accessibility_control_overlay"
	actionable.Fingerprint, actionable.ID = "actionable", "actionable"
	multipleSites := root
	multipleSites.Fingerprint, multipleSites.ID = "correlation", "correlation"
	multipleSites.Locations = []finding.Location{location, otherLine.Locations[0]}
	items := []finding.Finding{root, otherLine, otherFile, global, unknownLine, unknownAPI, unknownGesture, actionable, multipleSites}
	if got := normalizeBehaviorObservations(items); len(got) != len(items) {
		t.Fatalf("distinct calls, APIs, unknown locations or correlations were merged: %+v", got)
	}
}

func TestAccessibilityObservationsSurviveTypedFindingRefresh(t *testing.T) {
	const file = "recovered/payload.dex#code/app/s.smali"
	result := types.NewAnalysisResult("fixture.apk")
	analysis := &types.FileAnalysis{Path: file, Type: types.FileTypeSmali, IsAppCode: true}
	for _, title := range []string{
		"AccessibilityService API: getrootinactivewindow", "getRootInActiveWindow API reference",
		"Screen content access: getrootinactivewindow",
	} {
		match := newMatch(types.CategoryAccessibilityCapability, file, 2264, title, "recovered embedded DEX", false)
		match.Severity = types.SeverityInfo
		match.Metadata = map[string]string{"title": title}
		analysis.Matches = append(analysis.Matches, match)
		result.Findings = append(result.Findings, typedFindingFromMatch(match, "")) // stale pre-fix export
	}
	result.Files[file] = analysis
	for range 3 {
		RefreshTypedFindings(result)
		var apis []finding.Finding
		for _, item := range result.Findings {
			if strings.HasPrefix(item.RuleID, "legacy.accessibility_capability.") {
				apis = append(apis, item)
			}
		}
		if len(apis) != 1 || apis[0].Occurrences != 1 || apis[0].Locations[0].Line != 2264 {
			t.Fatalf("typed refresh reintroduced aliases or changed the source site: %+v", apis)
		}
	}
}
