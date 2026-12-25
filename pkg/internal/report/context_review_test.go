package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestContextReviewConsistentAcrossReportSurfaces(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	item := finding.FromLegacy(finding.LegacyInput{RuleID: "runtime_module", Kind: finding.KindInventory,
		Category: "DYNAMIC_LOAD", Severity: "info", Evidence: "DexClassLoader", Location: finding.Location{File: "Loader.smali", Line: 20}})
	item.Explanation = &finding.Explanation{Status: "needs_context"}
	r.Findings = []finding.Finding{item}
	view := NewViewBuilder(r, russianOptions()).BuildHTMLView(DefaultHTMLOptions())
	if view.Report.Summary.RiskLabel != "REVIEW" || view.Report.Suspicion.Score != 0 ||
		!strings.Contains(view.Report.Summary.Verdict, "safety is not established") {
		t.Fatalf("report summary inferred safety: %+v", view.Report.Summary)
	}
	var output strings.Builder
	reporter := russianReporter(r)
	reporter.buildHeroSection(&output, view)
	for _, want := range []string{"Уязвимости", "Вредоносный код", `<strong>0<small> / 100`} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	fullHTML := reporter.BuildHTML()
	if strings.Count(fullHTML, `class="domain-score"`) != 2 || strings.Contains(output.String(), "Нужна ручная проверка") || strings.Contains(fullHTML, `id="comparative"`) || strings.Contains(fullHTML, `href="#comparative"`) {
		t.Fatal("HTML must show the overall score only in the overview")
	}
	for _, bad := range []string{"REVIEW RISK", "Likely Safe", "CLEAN", "No Significant Issues"} {
		if strings.Contains(output.String(), bad) {
			t.Errorf("HTML implies unsupported safety: %q", bad)
		}
	}
	markdown := NewMarkdownRenderer(russianOptions()).Render(view.Report)
	if !strings.Contains(markdown, "| Уязвимости | Вредоносный код |") || !strings.Contains(markdown, "safety is not established") {
		t.Fatal("Markdown lost the context-review assessment")
	}
}
