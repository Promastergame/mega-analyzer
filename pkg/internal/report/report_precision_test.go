package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/decisionai"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestHotspotReasoningDoesNotInventLicensingOrIndependence(t *testing.T) {
	for _, category := range []types.Category{
		types.CategoryDynamicLoad, types.CategoryNetworkCall, types.CategoryExportedComponent,
		types.CategoryManifestPermission, types.CategoryResource, types.CategoryMalware,
	} {
		t.Run(string(category), func(t *testing.T) {
			result := types.NewAnalysisResult("fixture.apk")
			result.Piracy = &types.PiracyAnalysis{Confidence: 0}
			hs := types.Hotspot{Path: "smali/app/Loader.smali", Score: 80, MatchCount: 6, CriticalCount: 6, Categories: []types.Category{category}}
			steps := NewViewBuilder(result, russianOptions()).buildReasoningChain(hs)
			var details strings.Builder
			for _, step := range steps {
				details.WriteString(step.Detail)
				details.WriteString("\n")
				if step.Tag == "−0.50" || step.Tag == "confirm" {
					t.Fatalf("explanation invented a score adjustment or independent confirmation: %+v", step)
				}
			}
			for _, unsupported := range []string{
				"license check or its bypass", "Piracy detector did not confirm", "license phone-home",
				"tampered check", "Multiple independent signals", "tagged critical", "proof of piracy",
			} {
				if strings.Contains(details.String(), unsupported) {
					t.Fatalf("generic %s hotspot invented licensing or corroboration: %s", category, details.String())
				}
			}
			if !strings.Contains(details.String(), "Несколько совпадений могут относиться к одной операции") || !strings.Contains(details.String(), "Для подтверждения выполнения нужны данные о вызове") {
				t.Fatalf("overlap/static limitations missing: %s", details.String())
			}
			if strings.Contains(details.String(), "Модель лицензирования и защиты") {
				t.Fatal("unrelated model abstention attached to non-protection hotspot")
			}
			if len(steps) < 2 || steps[0].Kind != "trigger" || steps[1].Detail == "" {
				t.Fatalf("meaningful static review context was lost: %+v", steps)
			}
		})
	}
}

func TestBenignProtectionPredictionDoesNotBecomeSafetyVerdict(t *testing.T) {
	result, _, _ := reviewFixture()
	before := decisionai.FindingSnapshotSHA256(result.Findings)
	output := russianReporter(result).BuildHTML()
	for _, expected := range []string{
		"GNN_DIAGNOSTICS.json",
		"Безопасность приложения эта модель не оценивает",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("negative protection class lost scope or acceptance limits: %s", expected)
		}
	}
	if strings.Contains(output, "Прогноз класса") || strings.Contains(output, "no licensing/protection pattern (model class: benign)") {
		t.Fatal("negative prediction still attached to primary finding card")
	}
	if decisionai.FindingSnapshotSHA256(result.Findings) != before {
		t.Fatal("model explanation changed the canonical findings")
	}
}

func TestPatternFlagsAndHotspotStrengthAreNotSeverityOrVerdictConfidence(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	path := "smali/app/Loader.smali"
	result.Files[path] = &types.FileAnalysis{Path: path, Type: types.FileTypeSmali, IsAppCode: true, Matches: []types.Match{{
		Categorized: types.Categorized{Category: types.CategoryDynamicLoad},
		Text:        "DexClassLoader", Pattern: "DexClassLoader", IsCritical: true, Severity: types.SeverityInfo,
	}}}
	result.Stats.TotalMatches, result.Stats.CriticalMatches = 10, 6
	result.Hotspots = []types.Hotspot{{Path: path, Score: 20, MatchCount: 10, CriticalCount: 6, Categories: []types.Category{types.CategoryDynamicLoad}}}
	result.Findings = []finding.Finding{{Fingerprint: "loading", Kind: finding.KindMalware, Category: "malware", RuleID: "fixture.loading", Severity: "high", Confidence: .9, Title: "Hidden code loading"}}
	result.RiskProfile = rating.ComputeResultProfile(result)
	view := NewViewBuilder(result, russianOptions()).Build()
	wantStrength := estimateConfidence(result.Hotspots[0])
	if view.RiskSummary.Confidence != wantStrength {
		t.Fatalf("display change altered underlying heuristic: got %.4f want %.4f", view.RiskSummary.Confidence, wantStrength)
	}
	markdown := NewMarkdownReporter(result).BuildMarkdown()
	html := russianReporter(result).BuildHTML()
	if !strings.Contains(markdown, "Hotspot Signal Strength:") || !strings.Contains(markdown, "not calibrated confidence in the verdict") || strings.Contains(markdown, "**Analysis Confidence:**") {
		t.Fatal("Markdown still treats average hotspot heuristic as verdict confidence")
	}
	for _, expected := range []string{"Приоритет совпадений", "Доля отмеченных совпадений", ">Приоритетное</span>", "включая метаданные", "по точной позиции находки", "Высокие и критические находки"} {
		if !strings.Contains(html, expected) {
			t.Fatalf("HTML pattern inventory still presented as finding severity: %s", expected)
		}
	}
	if strings.Contains(html, ">CRITICAL</span>") || strings.Contains(html, "Finding Severity Distribution") {
		t.Fatal("raw pattern priority was displayed as critical finding severity")
	}
	if len(result.Findings) != 1 || result.Stats.TotalMatches != 10 || result.Stats.CriticalMatches != 6 {
		t.Fatal("clarifying presentation mutated findings or raw counts")
	}
}

func TestRiskSummaryDoesNotPromoteInventoryOrRawPriority(t *testing.T) {
	result := types.NewAnalysisResult("observations.apk")
	result.Findings = []finding.Finding{
		{Fingerprint: "digest", RuleID: "digest.review", Kind: finding.KindInventory, Category: string(types.CategoryWeakCrypto), Title: "Legacy digest", Severity: "info"},
		{Fingerprint: "pending", RuleID: "pending.review", Kind: finding.KindInventory, Category: string(types.CategoryPendingIntentVuln), Title: "Mutable notification token", Severity: "info"},
		{Fingerprint: "protection", RuleID: "protection", Kind: finding.KindHardening, Category: string(types.CategorySecurity), Severity: "critical"},
	}
	result.MatchesByCategory[types.CategoryWeakCrypto] = 500
	result.MatchesByCategory[types.CategoryPendingIntentVuln] = 500
	result.Hotspots = []types.Hotspot{{Path: "Observation.smali", Score: 100, MatchCount: 1000, CriticalCount: 1000}}
	view := NewViewBuilder(result, russianOptions()).Build()
	if len(view.RiskSummary.ByCategory) != 0 || len(view.RiskSummary.KeyFindings) != 0 || view.RiskSummary.OverallRisk != types.RiskNone {
		t.Fatalf("inventory or raw priority regained actionable risk: %+v", view.RiskSummary)
	}
	html := russianReporter(result).BuildHTML()
	if !strings.Contains(html, "баллы за угрозы и уязвимости не начислены") {
		t.Fatal("HTML risk summary does not explain observation-only result")
	}
}

func TestRiskSummaryRetainsUniqueDefectsWithoutHotspotsOrCountEscalation(t *testing.T) {
	result := types.NewAnalysisResult("defect.apk")
	item := finding.Finding{Fingerprint: "real-cipher", RuleID: "crypto.ecb", Kind: finding.KindVulnerability,
		Category: string(types.CategoryWeakCrypto), Title: "ECB cipher operation", Severity: "medium",
		Locations: []finding.Location{{File: "smali/app/Cipher.smali", Line: 12}}}
	result.Findings = []finding.Finding{item, item}
	result.MatchesByCategory[types.CategoryWeakCrypto] = 10000
	view := NewViewBuilder(result, DefaultOptions()).Build()
	if len(view.RiskSummary.ByCategory) != 1 {
		t.Fatalf("real finding disappeared without hotspots: %+v", view.RiskSummary.ByCategory)
	}
	row := view.RiskSummary.ByCategory[0]
	if row.Risk != types.RiskMedium || row.Indicators != 1 || row.TopFile != "Cipher.smali" {
		t.Fatalf("duplicates/raw count changed finding severity or unique count: %+v", row)
	}
	if len(view.RiskSummary.KeyFindings) != 1 || !strings.Contains(view.RiskSummary.KeyFindings[0], "ECB cipher operation") || !strings.Contains(view.RiskSummary.KeyFindings[0], "Cipher.smali:12") {
		t.Fatalf("key finding lacks concrete evidence: %+v", view.RiskSummary.KeyFindings)
	}
	markdown := NewMarkdownReporter(result).BuildMarkdown()
	if !strings.Contains(markdown, "Counts do not raise severity; inventory and hardening are excluded") || !strings.Contains(markdown, "| Unique findings |") {
		t.Fatal("Markdown category matrix lost actionable severity semantics")
	}
}
