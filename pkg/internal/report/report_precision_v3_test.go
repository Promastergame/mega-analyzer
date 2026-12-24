package report

import (
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/decisionai"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestRawPatternFlagsDoNotInheritGlobalRuleSeverity(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.Files["Loader.smali"] = &types.FileAnalysis{Path: "Loader.smali", Type: types.FileTypeSmali, IsAppCode: true,
		Matches: []types.Match{{Pattern: "DexClassLoader", Categorized: types.Categorized{Category: types.CategoryDynamicLoad}}}}
	r.RuleMatches = []types.Match{{IsCritical: true, Metadata: map[string]string{"rule_id": "fixture.dropper", "severity": "high", "score": "80"}}}
	r.Finalize(time.Now())
	view := NewViewBuilder(r, DefaultOptions()).BuildHTMLView(DefaultHTMLOptions())
	if view.Report.Stats.PatternFlags != 0 || view.Report.Stats.PatternMatches != 1 || view.Matches[0].Critical {
		t.Fatalf("header/table raw flag populations disagree: %+v", view.Report.Stats)
	}
	var chart strings.Builder
	NewHTMLReporter(r).buildConfidenceChart(&chart, view)
	if !strings.Contains(chart.String(), `class="conf-bar-value">0</span>`) || !strings.Contains(chart.String(), `class="conf-bar-value">1</span>`) {
		t.Fatal("distribution does not preserve one unflagged raw observation")
	}
	if r.Stats.CriticalMatches != 1 {
		t.Fatal("presentation changed the combined internal statistics")
	}
}

func TestProtectionPredictionsStayInTheirDomain(t *testing.T) {
	d := types.GNNMethodDiagnostic{PredictedClass: "license-check", PassesQualityGate: true}
	for _, item := range []TypedFindingView{
		{Kind: "malware", RuleID: "dropper_reflection_loading"},
		{Kind: "hardening", RuleID: "android12.exported"},
		{Kind: "inventory", RuleID: "privacy.device"},
	} {
		if relevantProtectionPrediction(item, d) {
			t.Fatalf("unrelated prediction attached to %+v", item)
		}
	}
	item := TypedFindingView{Kind: "hardening", RuleID: "license.integrity"}
	if !relevantProtectionPrediction(item, d) {
		t.Fatal("accepted relevant protection prediction was lost")
	}
	d.PassesQualityGate = false
	if relevantProtectionPrediction(item, d) {
		t.Fatal("rejected prediction became finding evidence")
	}
	d.PassesQualityGate, d.PredictedClass = true, "benign"
	if relevantProtectionPrediction(item, d) {
		t.Fatal("negative class became a safety vote")
	}
}

func TestPermissionProfilesStayDiagnosticAndDeviceHintsAreGrouped(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	path := "MobInfo.smali"
	for line := 1; line <= 3; line++ {
		r.Findings = append(r.Findings, finding.FromLegacy(finding.LegacyInput{RuleID: "legacy.custom_keyword.device", Kind: finding.KindInventory,
			Title: "Custom keyword [device]", Location: finding.Location{File: path, Line: line}, Evidence: "getDeviceId"}))
	}
	r.Files[path] = &types.FileAnalysis{Path: path, Type: types.FileTypeSmali, IsAppCode: true, Matches: []types.Match{
		{File: path, Line: 1, Metadata: map[string]string{"keyword_source": "builtin_default", "keyword_tag": "device"}},
		{File: path, Line: 2, Metadata: map[string]string{"keyword_source": "builtin_default", "keyword_tag": "device"}},
		{File: path, Line: 3, Metadata: map[string]string{"keyword_source": "user", "keyword_tag": "device"}},
	}}
	r.Findings = append(r.Findings, finding.FromLegacy(finding.LegacyInput{RuleID: "sms_hijacker_full", Kind: finding.KindInventory, Title: "Manifest permission profile"}))
	r.RuleMatches = []types.Match{{Metadata: map[string]string{"rule_id": "sms_hijacker_full", "finding_kind": "inventory", "score": "0", "rule_name": "Manifest permission profile"}}}
	before := decisionai.FindingSnapshotSHA256(r.Findings)
	view := NewViewBuilder(r, DefaultOptions()).Build()
	if len(view.RuleFindings) != 0 || len(view.TypedFindings) != 2 {
		t.Fatalf("supporting permission profile or repeated keyword leaked into main view: %+v", view.TypedFindings)
	}
	var grouped, user bool
	for _, item := range view.TypedFindings {
		if item.Title == "Device identifier API references" {
			grouped = len(item.Locations) == 2 && len(item.EvidenceItems) == 2
		}
		user = user || item.Title == "Custom keyword [device]" && item.Line == 3
	}
	if !grouped || !user || decisionai.FindingSnapshotSHA256(r.Findings) != before {
		t.Fatal("grouping lost evidence, user keyword semantics or mutated canonical findings")
	}
}

func TestHighCanonicalHotspotDoesNotGetLowSignalVerdict(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	hs := types.Hotspot{Path: "Loader.smali", Score: 40, MatchCount: 1, ActionableCount: 1, StrongestSeverity: "HIGH", Categories: []types.Category{types.CategoryMalwareCombo}}
	steps := NewViewBuilder(r, russianOptions()).buildReasoningChain(hs)
	for _, step := range steps {
		if step.Kind == "verdict" && (!strings.Contains(step.Detail, "Наивысший уровень: Высокий") || strings.Contains(step.Detail, "Низкий приоритет")) {
			t.Fatalf("deduplicated HIGH loader lost priority: %+v", step)
		}
	}
}

func TestUnknownRiskRemainsUnknownOutsideHero(t *testing.T) {
	view := HTMLReportView{Report: ReportView{Summary: SummaryView{RiskLabel: "UNKNOWN"}, Detections: DetectionsView{Groups: []DetectionGroupView{{Title: "Technical", Count: 1}}}}}
	r := russianReporter(types.NewAnalysisResult("fixture.apk"))
	var output strings.Builder
	r.buildRiskOverview(&output, view)
	r.buildSignalChain(&output, view)
	r.buildPatternHierarchy(&output, view)
	if strings.Contains(output.String(), "risk-card-value") || strings.Contains(output.String(), "Явных рисков не выявлено") {
		t.Fatal("secondary sections repeated or reinterpreted the overall risk")
	}
	output.Reset()
	r.buildHeroSection(&output, view)
	if !strings.Contains(output.String(), "Нет данных") {
		t.Fatal("overview lost the unknown assessment")
	}
}

func TestInconclusiveHTMLExposesActualAnalysisLimits(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.CodeRecovery = &types.CodeRecoverySummary{Status: "incomplete", Budgeted: 1, UnresolvedSources: 1}
	r.DataFlowStats.SliceLimitReached = true
	r.Findings = []finding.Finding{finding.FromLegacy(finding.LegacyInput{Kind: finding.KindVulnerability,
		RuleID: "fixture.defect", Title: "Retained defect", Severity: "high", Location: finding.Location{File: "Code.smali"}})}
	output := russianReporter(r).BuildHTML()
	for _, text := range []string{"Предварительная оценка", "Часть вложенного кода осталась непроверенной", "Проверка потоков данных достигла лимита", "Retained defect"} {
		if !strings.Contains(output, text) {
			t.Fatalf("incomplete HTML hid retained evidence or an actual limit: %s", text)
		}
	}
	complete := russianReporter(types.NewAnalysisResult("complete.apk")).BuildHTML()
	if strings.Contains(complete, "Предварительная оценка") {
		t.Fatal("complete result inherited another run's limitation")
	}
}
