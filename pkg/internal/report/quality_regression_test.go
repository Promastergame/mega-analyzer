package report

import (
	"fmt"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestReportRiskAndFindingOrderUseTypedEvidence(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Stats.TotalMatches = 1000
	r.Stats.CriticalMatches = 1000
	r.MatchesByCategory[types.CategorySecurity] = 1000
	for i := 0; i < 250; i++ {
		r.Findings = append(r.Findings, finding.FromLegacy(finding.LegacyInput{
			Kind: finding.KindInventory, Category: "inventory", RuleID: fmt.Sprintf("inventory.%03d", i),
			Title: "Background inventory", Severity: "info", Evidence: "inventory",
			Location: finding.Location{File: fmt.Sprintf("asset-%d", i)}}))
	}
	r.Findings = append(r.Findings, finding.FromLegacy(finding.LegacyInput{
		Kind: finding.KindMalware, Category: "MALWARE_COMBO", RuleID: "capture_pin",
		Title: "PIN capture indicator", Severity: "high", Evidence: "credential capture",
		Location: finding.Location{File: "capture.smali"}}))
	r.RiskProfile = rating.ComputeResultProfile(r)
	view := NewViewBuilder(r, russianOptions()).Build()
	if view.Suspicion.Score != 70 || view.RiskSummary.OverallRisk != types.RiskHigh || view.Summary.RiskLevel != types.RiskHigh {
		t.Fatalf("inconsistent global risk: %d / %v / %v", view.Suspicion.Score, view.RiskSummary.OverallRisk, view.Summary.RiskLevel)
	}
	if view.TypedFindings[0].RuleID != "capture_pin" {
		t.Fatal("inventory crowded out the malware finding")
	}
	md := NewMarkdownRenderer(russianOptions()).Render(view)
	if !strings.Contains(md, "| 0 / 100 | 70 / 100 |") || !strings.Contains(md, "PIN capture indicator") {
		t.Fatal("Markdown omitted canonical risk or important evidence")
	}
	if strings.Contains(md, "Protected") || strings.Contains(view.Summary.Verdict, "protection") ||
		!strings.Contains(md, "priority flags") || !strings.Contains(md, "do not verify a protection mechanism") {
		t.Fatal("raw security patterns were presented as verified application protections")
	}
	html := russianReporter(r).BuildHTML()
	if !strings.Contains(html, "<strong>70<small> / 100") || !strings.Contains(html, "Наиболее серьёзная находка в каждой категории") {
		t.Fatal("HTML overview did not use the typed profile")
	}
	if view.Stats.PriorityFindings != 1 || view.Stats.PatternFlags != 0 ||
		!strings.Contains(html, "Высокие и критические находки") || !strings.Contains(html, "Высокий риск") {
		t.Fatal("HTML priority counter or verdict misrepresented raw pattern flags")
	}
}

func TestRecoveredNetworkIndicatorsAreVisibleAndDeduplicated(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Files["smali/Loader.smali"] = &types.FileAnalysis{RecoveredArtifacts: []types.RecoveredArtifact{
		{Kind: "domain", Preview: "controller.example.org"},
		{Kind: "url", Preview: "https://controller.example.org/gate?token=do-not-display"},
		{Kind: "ip_address", Preview: "198.51.100.42"},
		{Kind: "domain", Preview: "com.buttonvpn.hjexqm"},
	}}
	r.Files["smali/Plain.smali"] = &types.FileAnalysis{Matches: []types.Match{{
		Categorized: types.Categorized{Category: types.CategoryNetworkEndpoint},
		Pattern:     "Server endpoint", Text: "https://plain.example.org/api",
	}}}
	view := NewViewBuilder(r, DefaultOptions()).Build()
	if len(view.NetworkIndicators) != 3 {
		t.Fatalf("network indicators = %#v", view.NetworkIndicators)
	}
	md := NewMarkdownRenderer(DefaultOptions()).Render(view)
	if !strings.Contains(md, "controller.example.org") || !strings.Contains(md, "plain.example.org") || !strings.Contains(md, "198.51.100.42") || strings.Contains(md, "do-not-display") {
		t.Fatal("network references missing or URL query disclosed")
	}
}

func TestCanonicalRecoveredEndpointEvidenceFeedsNetworkTable(t *testing.T) {
	r := types.NewAnalysisResult("fixture")
	r.Findings = []finding.Finding{{RuleID: "recovered.stage_endpoints", Evidence: []finding.Evidence{
		finding.NewEvidence("recovered_endpoint", "aggregate", "https://public.example.org/; https://controller.example.org/api?secret=omit", finding.Location{File: "wrong-summary-file.smali"}),
		finding.NewEvidence("recovered_endpoint", "endpoint", "https://controller.example.org/api?secret=omit", finding.Location{File: "recovered_code/hash.dex#code/Repo.smali", Line: 277}),
	}}}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(items) != 2 {
		t.Fatalf("network table lost canonical endpoints: %+v", items)
	}
	for _, item := range items {
		if item.Value == "controller.example.org" && (!item.Recovered || !strings.Contains(item.File, "Repo.smali:277")) {
			t.Fatalf("endpoint provenance lost: %+v", item)
		}
	}
}
