package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestActionablePriorityFlagsLinkOnlyExactOperationSites(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.TargetDir = "C:/extract/one"
	for _, file := range []string{"Loader.smali", "Other.smali", "AndroidManifest.xml"} {
		r.Files[file] = &types.FileAnalysis{Path: file, Type: types.FileTypeSmali, IsAppCode: true}
	}
	for _, line := range []int{10, 11, 30} {
		r.Files["Loader.smali"].Matches = append(r.Files["Loader.smali"].Matches, types.Match{
			SourceLocation: types.SourceLocation{File: "Loader.smali", Line: line}, Pattern: "loader API",
			Categorized: types.Categorized{Category: types.CategoryDynamicLoad}})
	}
	r.Files["Other.smali"].Matches = []types.Match{{SourceLocation: types.SourceLocation{File: "Other.smali", Line: 10}, Pattern: "same line in another file"}}
	r.Files["AndroidManifest.xml"].Matches = []types.Match{{SourceLocation: types.SourceLocation{File: "AndroidManifest.xml", Line: 7}, Pattern: "android.permission.INTERNET"}}
	for _, line := range []int{10, 30} {
		loc := finding.Location{File: "C:/extract/one/Loader.smali", Line: line}
		item := finding.FromLegacy(finding.LegacyInput{RuleID: "fixture.loader", Kind: finding.KindMalware,
			Severity: "high", EvidenceType: "rule_api_call", Evidence: "operation", Location: loc})
		item.Evidence = append(item.Evidence, finding.NewEvidence("rule_permission", "Prerequisite",
			"android.permission.INTERNET", finding.Location{File: "C:/extract/one/AndroidManifest.xml", Line: 7}))
		r.Findings = append(r.Findings, item)
	}
	view := NewViewBuilder(r, DefaultOptions()).BuildHTMLView(DefaultHTMLOptions())
	if view.Report.Stats.PatternFlags != 2 || view.Report.Stats.PatternMatches != 5 {
		t.Fatalf("header lost exact operation-site semantics: %+v", view.Report.Stats)
	}
	count := 0
	for _, row := range view.Matches {
		if row.Critical {
			count++
			if row.File != "Loader.smali" || row.Line != 10 && row.Line != 30 {
				t.Fatalf("flag leaked to nearby or supporting evidence: %+v", row)
			}
		}
	}
	if count != 2 {
		t.Fatalf("table flags disagree with header: %d", count)
	}
	if r.Files["Loader.smali"].Matches[0].IsCritical {
		t.Fatal("display priority changed the detector's raw evidence")
	}
	for _, group := range view.Report.Detections.Groups {
		for _, item := range group.Items {
			if item.File == "Loader.smali" && (item.Line == 10 || item.Line == 30) && !item.Critical {
				t.Fatal("pattern tree/group omitted exact actionable priority")
			}
		}
	}
}

func TestFPFilterShowsCanonicalCountAndNamesSourceCounters(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.FPFilterResults = &types.FPFilterOutput{}
	r.FPFilterResults.Stats.ConfirmedAppRisks = 4
	item := finding.FromLegacy(finding.LegacyInput{RuleID: "fixture.loader", Kind: finding.KindMalware,
		Severity: "high", Location: finding.Location{File: "Loader.smali", Line: 10}})
	r.Findings = []finding.Finding{item, item}
	var output strings.Builder
	russianReporter(r).buildFPFilterSection(&output, HTMLReportView{})
	if strings.Contains(output.String(), ">App Risks<") ||
		!strings.Contains(output.String(), `fp-stat-val">1</div><div class="fp-stat-label">Угрозы и уязвимости`) ||
		!strings.Contains(output.String(), `fp-stat-val">4</div><div class="fp-stat-label">Признаки в приложении`) {
		t.Fatal("pre-fusion source records were presented as extra actionable risks")
	}
}

func TestNetworkIndicatorsAndPatternCountsGroupABIsAndPorts(t *testing.T) {
	result := types.NewAnalysisResult("")
	for _, file := range []string{`lib\arm64-v8a\test.so`, "lib/armeabi-v7a/test.so"} {
		analysis := &types.FileAnalysis{Path: file, IsAppCode: true, Type: types.FileTypeNative}
		for _, value := range []string{"api.example.cc", "api.example.cc:4900", "api.example.cc:42"} {
			analysis.Matches = append(analysis.Matches, types.Match{
				SourceLocation: types.SourceLocation{File: file},
				Categorized:    types.Categorized{Category: types.CategoryNetworkEndpoint},
				Pattern:        value, Metadata: map[string]string{"rule_id": "native.network.rodata_reference", "finding_kind": "inventory"},
			})
		}
		result.Files[file] = analysis
	}
	view := NewViewBuilder(result, DefaultOptions()).Build()
	if len(view.NetworkIndicators) != 1 || view.NetworkIndicators[0].Value != "api.example.cc" ||
		strings.Join(view.NetworkIndicators[0].Ports, ", ") != "42, 4900" {
		t.Fatalf("unexpected network indicators: %+v", view.NetworkIndicators)
	}
	counts := VisibleCategoryCounts(result)
	if view.Stats.PatternMatches != 3 || counts[types.CategoryNetworkEndpoint] != 3 {
		t.Fatalf("ABI observations counted twice: %d / %+v", view.Stats.PatternMatches, counts)
	}
}

func TestSigningOnlyFindingAppearsInBothPrioritySections(t *testing.T) {
	result := types.NewAnalysisResult("")
	result.Findings = []finding.Finding{finding.FromLegacy(finding.LegacyInput{
		RuleID: "android.signing.example", Kind: finding.KindMalware,
		Severity: "high", Location: finding.Location{File: "APK Signing Block"},
	})}
	r := russianReporter(result)
	view := NewViewBuilder(result, DefaultOptions()).BuildHTMLView(DefaultHTMLOptions())
	var stages, priority strings.Builder
	r.buildSignalChain(&stages, view)
	r.buildConfidenceChart(&priority, view)
	if view.Report.Stats.PatternFlags != 0 || view.Report.Stats.PriorityFindings != 1 ||
		!strings.Contains(stages.String(), "Высокие и критические находки · 1") ||
		!strings.Contains(priority.String(), `conf-stat-value">1</span><span class="conf-stat-label">Высокие и критические находки`) {
		t.Fatalf("signature finding was lost or counted as a pattern match: %+v", view.Report.Stats)
	}
}
