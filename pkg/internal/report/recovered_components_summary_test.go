package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func summaryComponentFixture(class, kind, source string) finding.Finding {
	return finding.Finding{RuleID: finding.RuleRecoveredComponent, Kind: finding.KindInventory, Severity: "info", Title: "Manifest component in recovered DEX",
		Locations: []finding.Location{{File: "AndroidManifest.xml", Class: class, Line: 9}},
		Evidence: []finding.Evidence{
			{Type: "manifest_component", Snippet: kind + " " + class, Location: finding.Location{File: "AndroidManifest.xml", Class: class, Line: 9}},
			{Type: "recovered_component_class", Snippet: class, Location: finding.Location{File: source, Class: class}},
			{Type: "component_callback", Snippet: "onCreate()V", Location: finding.Location{File: source, Class: class, Method: "onCreate", Line: 12}},
		}}
}

func TestRecoveredComponentSummaryGroupsAppAndSDKAndRetainsJSON(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	for _, class := range []string{"androidx.work.WorkManagerService", "app.SecretReceiver", "com.google.Provider", "vendored.library.Service"} {
		source := "recovered_code/payload.dex#code/" + strings.ReplaceAll(class, ".", "/") + ".smali"
		r.Findings = append(r.Findings, summaryComponentFixture(class, "service", source))
		if strings.HasPrefix(class, "vendored.") {
			r.Files[source] = &types.FileAnalysis{IsLibrary: true}
		}
	}
	before, _ := json.Marshal(r.Findings)
	view := NewViewBuilder(r, DefaultOptions()).Build()
	if len(view.TypedFindings) != 0 || len(view.RecoveredComponents) != 4 {
		t.Fatalf("component cards were not replaced by table rows: %+v", view)
	}
	if view.RecoveredComponents[0].Class != "app.SecretReceiver" || view.RecoveredComponents[0].SDK {
		t.Fatalf("app rows must precede SDK rows: %+v", view.RecoveredComponents)
	}
	app, sdk := recoveredComponentsCounts(view.RecoveredComponents)
	if app != 1 || sdk != 3 {
		t.Fatalf("group counts = %d/%d", app, sdk)
	}
	for _, lang := range []Language{"en", "ru"} {
		opts := DefaultOptions()
		opts.Language = lang
		var rendered strings.Builder
		NewHTMLReporter(r).WithMarkdownOptions(opts).buildRecoveredComponents(&rendered, view.RecoveredComponents)
		if strings.Count(rendered.String(), "<table>") != 1 || strings.Count(rendered.String(), "<tr>") != 5 {
			t.Fatalf("expected one summary table: %s", rendered.String())
		}
		for _, output := range []string{rendered.String(), NewMarkdownRenderer(opts).Render(view)} {
			for _, want := range []string{"app.SecretReceiver", "androidx.work.WorkManagerService", "com.google.Provider", "vendored.library.Service", "onCreate", "payload.dex"} {
				if !strings.Contains(output, want) {
					t.Errorf("%s summary omitted %s", lang, want)
				}
			}
			if strings.Contains(output, "Manifest component in recovered DEX") {
				t.Errorf("%s retained an individual card", lang)
			}
		}
	}
	if !strings.Contains(view.PlainBrief.Meaning, "4 components") {
		t.Fatalf("plain brief lost component count: %+v", view.PlainBrief)
	}
	after, _ := json.Marshal(r.Findings)
	if string(before) != string(after) {
		t.Fatal("report curation mutated canonical JSON findings")
	}
}

func TestAccessibilityCompositeCurationIsScopedAndInformational(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	source := "recovered_code/one.dex#code/app/Control.smali"
	otherStage := "recovered_code/two.dex#code/app/Control.smali"
	otherClass := "recovered_code/one.dex#code/app/Other.smali"
	r.Findings = append(r.Findings, finding.Finding{ID: "composite", RuleID: "android.rat.accessibility_control_overlay", Kind: finding.KindMalware, Severity: "high", Locations: []finding.Location{{File: "AndroidManifest.xml"}, {File: source, Class: "app.Control"}}})
	for i := range 40 {
		r.Findings = append(r.Findings, finding.Finding{ID: fmt.Sprint(i), RuleID: fmt.Sprintf("legacy.accessibility_capability.%d", i), Kind: finding.KindInventory, Severity: "info", Locations: []finding.Location{{File: source, Line: i + 1}}})
	}
	for _, item := range []finding.Finding{
		{ID: "different-stage", RuleID: "legacy.accessibility_capability.a", Severity: "info", Locations: []finding.Location{{File: otherStage}}},
		{ID: "different-class", RuleID: "legacy.accessibility_capability.b", Severity: "info", Locations: []finding.Location{{File: otherClass}}},
		{ID: "actionable", RuleID: "legacy.accessibility_capability.c", Severity: "medium", Locations: []finding.Location{{File: source}}},
		{ID: "other-rule", RuleID: "other.inventory", Severity: "info", Locations: []finding.Location{{File: source}}},
		{ID: "mixed-scope", RuleID: "legacy.accessibility_capability.d", Severity: "info", Locations: []finding.Location{{File: source}, {File: otherStage}}},
		{ID: "manifest-only", RuleID: "legacy.accessibility_capability.e", Severity: "info", Locations: []finding.Location{{File: "AndroidManifest.xml"}}},
	} {
		r.Findings = append(r.Findings, item)
	}
	if got := NewViewBuilder(r, DefaultOptions()).buildTypedFindings(); len(got) != 7 {
		t.Fatalf("curation hid independent evidence or retained the 40 duplicates: %+v", got)
	}
	r.Findings[0].Severity = "medium"
	if got := NewViewBuilder(r, DefaultOptions()).buildTypedFindings(); len(got) != len(r.Findings) {
		t.Fatal("non-HIGH composite suppressed INFO observations")
	}
}

func TestFilterLogOmitsSummarizedComponentsAndCoveredCapabilities(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	source := "recovered_code/one.dex#code/app/Control.smali"
	r.Findings = []finding.Finding{{RuleID: "android.rat.accessibility_control_overlay", Severity: "high", Locations: []finding.Location{{File: source}}}}
	makeRow := func(rule, file string, severity types.Severity) types.ClassifiedFinding {
		return types.ClassifiedFinding{Original: &types.Match{Category: types.CategoryAccessibilityCapability, Severity: severity, Metadata: map[string]string{"rule_id": rule}, SourceLocation: types.SourceLocation{File: file}}, Verdict: types.VerdictObservation}
	}
	items := []types.ClassifiedFinding{
		makeRow(finding.RuleRecoveredComponent, "AndroidManifest.xml", types.SeverityInfo),
		makeRow("", source, types.SeverityInfo),
		makeRow("legacy.accessibility_capability.a", source, types.SeverityInfo),
		makeRow("legacy.accessibility_capability.b", "recovered_code/two.dex#code/app/Control.smali", types.SeverityInfo),
		makeRow("legacy.accessibility_capability.c", source, types.SeverityMedium),
		makeRow("independent.rule", source, types.SeverityInfo),
	}
	got := newAccessibilityCompositeCoverage(r).filterLogRows(r, nativeFilterLogRows(items))
	if len(got) != 3 || len(items) != 6 {
		t.Fatalf("filter log curation lost scope/severity boundary: %+v", got)
	}
}

func TestRecoveredComponentSummaryEscapesClassAndSource(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.Findings = []finding.Finding{summaryComponentFixture("app.<script>", "service", `recovered_code/<img>.dex#code/app/<script>.smali`)}
	view := NewViewBuilder(r, DefaultOptions()).Build()
	var html strings.Builder
	NewHTMLReporter(r).buildRecoveredComponents(&html, view.RecoveredComponents)
	for _, output := range []string{html.String(), NewMarkdownRenderer(DefaultOptions()).Render(view)} {
		if strings.Contains(output, "<script>") || strings.Contains(output, "<img>") {
			t.Fatalf("summary did not escape untrusted content: %s", output)
		}
	}
}
