package report

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func riskScaleFixture(partial bool) *types.AnalysisResult {
	r := types.NewAnalysisResult("fixture.apk")
	for i := 0; i < 17; i++ {
		severity := "high"
		if i == 0 {
			severity = "critical"
		}
		r.Findings = append(r.Findings, finding.FromLegacy(finding.LegacyInput{Kind: finding.KindMalware, Category: "MALWARE", RuleID: fmt.Sprintf("fixture.%d", i), Title: "Retained behavior", Severity: severity, Location: finding.Location{File: "app/Controller.smali", Line: i + 1}}))
	}
	r.DataFlowStats.SliceLimitReached = partial
	return r
}

func TestReportUsesExactCategoryScaleAndKeepsPartialCritical(t *testing.T) {
	for _, partial := range []bool{false, true} {
		for _, lang := range []Language{"en", "ru"} {
			r := riskScaleFixture(partial)
			assertRiskScaleReports(t, r, lang, map[bool]int{false: 100, true: 92}[partial])
		}
	}
}

func assertRiskScaleReports(t *testing.T, r *types.AnalysisResult, lang Language, want int) {
	t.Helper()
	opts := DefaultOptions()
	opts.Language = lang
	view := NewViewBuilder(r, opts).Build()
	profile := view.Suspicion.Profile
	if profile == nil || profile.OverallScore != want || profile.Scores.Malware != want || profile.Categories[rating.CatMalware].Score100 != want || profile.Categories[rating.CatMalware].Level != "CRITICAL" || view.RiskSummary.OverallRisk != types.RiskCritical || view.Summary.RiskLevel != types.RiskCritical {
		t.Fatalf("report downgraded retained critical evidence: %+v / %+v", profile, view.RiskSummary)
	}
	mdRenderer := NewMarkdownRenderer(opts)
	var mdOutput strings.Builder
	mdRenderer.sb = markdownWriter{Writer: &mdOutput}
	mdRenderer.renderDashboard(view)
	md := mdOutput.String()
	var htmlOutput strings.Builder
	NewHTMLReporter(r).WithMarkdownOptions(opts).buildRiskOverview(&htmlOutput, HTMLReportView{Report: view})
	html := htmlOutput.String()
	if !strings.Contains(md, fmt.Sprintf("| %s | %d/100 | %s |", lang.reportLabel("Malware & Threats"), want, lang.reportLabel("CRITICAL"))) || strings.Contains(md, "max category score × 10") || !strings.Contains(html, fmt.Sprintf("<dd>%d / 100 · %s</dd>", want, lang.reportLabel("CRITICAL"))) {
		t.Fatalf("human report retained mismatched category scale: lang=%s want=%d", lang, want)
	}
	if !strings.Contains(md, riskScoreLegend(lang)) || !strings.Contains(html, riskScoreLegend(lang)) {
		t.Fatal("score grouping/coverage legend missing")
	}
}

func TestRiskScaleSavedReportReplay(t *testing.T) {
	path := os.Getenv("MEGA_TEST_RISK_REPORT")
	if path == "" {
		t.Skip("set MEGA_TEST_RISK_REPORT to a local saved analysis.json")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	// Replay the saved evidence used by scoring without retaining unrelated
	// graph/file bodies from a large report on memory-constrained hosts.
	var saved struct {
		Findings      []finding.Finding          `json:"findings"`
		RiskProfile   interface{}                `json:"risk_profile"`
		Coverage      types.CoverageStats        `json:"coverage"`
		DataFlowStats types.DataFlowStats        `json:"data_flow_stats"`
		Run           *types.RunMetadata         `json:"run"`
		CodeRecovery  *types.CodeRecoverySummary `json:"code_recovery"`
	}
	if err = json.NewDecoder(file).Decode(&saved); err != nil {
		t.Fatal(err)
	}
	result := types.NewAnalysisResult("saved-report.apk")
	result.Findings, result.RiskProfile = saved.Findings, saved.RiskProfile
	result.Coverage, result.DataFlowStats = saved.Coverage, saved.DataFlowStats
	result.Run, result.CodeRecovery = saved.Run, saved.CodeRecovery
	assertRiskScaleReports(t, result, "ru", 92)
	profile := rating.ComputeResultProfile(result)
	t.Logf("saved report replay: overall=%d/%s malware=%d category=%d/%s partial=%v", profile.OverallScore, profile.OverallLevel, profile.Scores.Malware, profile.Categories[rating.CatMalware].Score100, profile.Categories[rating.CatMalware].Level, profile.Inconclusive)
}
