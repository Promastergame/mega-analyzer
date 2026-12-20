package rating

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestCategoryExactScaleRetainsCriticalEvidenceAndCoverageCeilings(t *testing.T) {
	for _, tc := range []struct {
		name     string
		kind     finding.Kind
		severity string
		count    int
		partial  bool
		want     int
		level    string
	}{
		{"complete single critical", finding.KindMalware, "critical", 1, false, 90, "CRITICAL"},
		{"complete corroborated critical", finding.KindMalware, "critical", 4, false, 100, "CRITICAL"},
		{"partial corroborated critical", finding.KindMalware, "critical", 4, true, 92, "CRITICAL"},
		{"partial critical vulnerability", finding.KindVulnerability, "critical", 4, true, 84, "HIGH"},
		{"many high findings stay high", finding.KindMalware, "high", 20, true, 80, "HIGH"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult("fixture.apk")
			for i := 0; i < tc.count; i++ {
				r.Findings = append(r.Findings, profileFinding(tc.kind, "MALWARE", fmt.Sprintf("fixture.%d", i), tc.severity))
			}
			r.DataFlowStats.SliceLimitReached = tc.partial
			p := ComputeResultProfile(r)
			cat := p.Categories[CatMalware]
			if p.OverallScore != tc.want || cat.Score100 != tc.want || cat.ScoreOutOf100() != tc.want || cat.Score != (tc.want+5)/10 || cat.Level != tc.level || p.OverallLevel != tc.level || p.Inconclusive != tc.partial {
				t.Fatalf("category/domain/coverage disagree: %+v / %+v", p, cat)
			}
			data, err := json.Marshal(cat)
			if err != nil {
				t.Fatal(err)
			}
			var saved map[string]interface{}
			if json.Unmarshal(data, &saved) != nil || saved["score"] != float64(cat.Score) || saved["score100"] != float64(tc.want) {
				t.Fatalf("JSON compatibility lost: %s", data)
			}
		})
	}
}

func TestSavedPartialCategoryRepairsLegacyEightWithoutMutatingInput(t *testing.T) {
	old := RiskProfile{OverallScore: 92, OverallLevel: "CRITICAL", Inconclusive: true, Categories: map[string]CategoryRating{
		CatMalware:  {Category: CatMalware, Name: "Malware & Threats", Score: 8, Level: "HIGH", MaxScore: 90, Count: 17},
		CatSecurity: {Category: CatSecurity, Name: "Security & Protection", Score: 7, Level: "HIGH", MaxScore: 70, Count: 1},
	}}
	r := types.NewAnalysisResult("saved.apk")
	r.RiskProfile = old
	p, ok := ResultProfile(r)
	if !ok || p.Categories[CatMalware].Score100 != 92 || p.Categories[CatMalware].Level != "CRITICAL" || p.Categories[CatSecurity].Score100 != 70 || old.Categories[CatMalware].Score != 8 || old.Categories[CatMalware].Score100 != 0 {
		t.Fatalf("legacy profile repair changed original or lost scales: %+v / %+v", p, old)
	}
}

func TestCategoryGroupsAndFindingKindDomainsRetainDifferentInputs(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.Findings = []finding.Finding{
		profileFinding(finding.KindMalware, "PRIVACY", "exfiltration", "high"),
		profileFinding(finding.KindVulnerability, "PRIVACY", "data_exposure", "high"),
	}
	p := ComputeResultProfile(r)
	if p.Categories[CatPrivacy].Score100 != 80 || p.Scores.Malware != 70 || p.Scores.Vulnerabilities != 70 {
		t.Fatalf("category and domain inputs were conflated: %+v", p)
	}
}

func profileFinding(kind finding.Kind, category, rule, severity string) finding.Finding {
	return finding.FromLegacy(finding.LegacyInput{Kind: kind, Category: category,
		RuleID: rule, Title: rule, Severity: severity, Evidence: rule, Confidence: 0.9,
		Location: finding.Location{File: "sample.smali", Line: 12}})
}

func TestTypedProfileExcludesInventoryAndHardening(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	for i := 0; i < 500; i++ {
		r.Findings = append(r.Findings,
			profileFinding(finding.KindInventory, "MANIFEST_PERMISSION", "camera", "critical"),
			profileFinding(finding.KindHardening, "SSL_PINNING", "pinning", "high"))
	}
	if p := ComputeResultProfile(r); p.OverallScore != 0 || p.OverallLevel != "SAFE" {
		t.Fatalf("inventory/hardening produced risk: %#v", p)
	}
	malware := profileFinding(finding.KindMalware, "MALWARE_COMBO", "credential_capture", "critical")
	r.Findings = append(r.Findings, malware, malware)
	p := ComputeResultProfile(r)
	if p.OverallScore != 90 || p.Categories[CatMalware].Count != 1 || p.Categories[CatMalware].Level != "CRITICAL" {
		t.Fatalf("critical malware lost or duplicates inflated risk: %#v", p)
	}
}

func TestLegacyResultsWithoutTypedFindingsKeepFallback(t *testing.T) {
	r := types.NewAnalysisResult("legacy")
	if _, ok := ResultProfile(r); ok {
		t.Fatal("uncomputed empty profile replaced legacy score")
	}
	r.RiskProfile = ComputeResultProfile(r)
	if p, ok := ResultProfile(r); !ok || p.OverallScore != 0 {
		t.Fatalf("computed empty profile = %#v / %v", p, ok)
	}
}

// An incomplete run (data-flow budget) must not present an unconditional
// CRITICAL: the score is capped at the HIGH band and the profile is flagged.
func TestIncompleteRunIsInconclusiveAndCapped(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Findings = append(r.Findings,
		profileFinding(finding.KindVulnerability, "C2", "c2_transfer", "critical"))
	r.DataFlowStats.SliceLimitReached = true
	p := ComputeResultProfile(r)
	if !p.Inconclusive || p.InconclusiveReason == "" {
		t.Fatalf("truncated run must be inconclusive: %#v", p)
	}
	if p.OverallScore > 84 || p.OverallLevel == "CRITICAL" {
		t.Fatalf("inconclusive run kept CRITICAL score: %#v", p)
	}
}

func TestIncompleteDataFlowDoesNotClaimArchiveWalkStopped(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Run = &types.RunMetadata{Status: "incomplete", StopReason: "coverage_limits_or_errors"}
	r.DataFlowStats.SliceLimitReached = true
	r.DataFlowStats.SlicesTruncated = 113
	r.DataFlowStats.SliceSteps = 500000

	p := ComputeResultProfile(r)
	if !p.Inconclusive || !strings.Contains(p.InconclusiveReason, "data-flow") {
		t.Fatalf("data-flow limit must be reported as incomplete evidence: %+v", p)
	}
	if strings.Contains(p.InconclusiveReason, "full coverage") || strings.Contains(p.InconclusiveReason, "archive were not analyzed") {
		t.Fatalf("data-flow truncation was misreported as incomplete archive coverage: %q", p.InconclusiveReason)
	}
}

// Unrelated low-priority inventory hotspots do not weaken the evidence of
// an identical retained finding; hotspot strength is not verdict confidence.
func TestInventoryHotspotsDoNotWeakenStaticFinding(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Findings = append(r.Findings,
		profileFinding(finding.KindVulnerability, "C2", "c2_transfer", "critical"))
	baseline := ComputeResultProfile(r)
	// Many weakly-corroborated hotspots (low critical ratio, low scores).
	for i := 0; i < 40; i++ {
		r.Hotspots = append(r.Hotspots, types.Hotspot{
			Path:  fmt.Sprintf("smali/com/app/F%d.smali", i),
			Score: 20, MatchCount: 100, CriticalCount: 1,
		})
	}
	p := ComputeResultProfile(r)
	conf := MeanHotspotConfidence(r.Hotspots)
	if conf >= 0.25 {
		t.Fatalf("test premise broken: confidence %v", conf)
	}
	if p.Inconclusive || p.OverallScore != baseline.OverallScore || p.OverallLevel != baseline.OverallLevel {
		t.Fatalf("unrelated hotspots altered the static finding assessment: before=%+v after=%+v", baseline, p)
	}
}

func TestUnavailableScopedModelDoesNotWeakenStaticFinding(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Findings = []finding.Finding{profileFinding(finding.KindMalware, "RAT", "reverse_shell", "critical")}
	baseline := ComputeResultProfile(r)
	r.GNNDiagnostics = &types.GNNDiagnostics{Status: "unavailable"}
	profile := ComputeResultProfile(r)
	if profile.Inconclusive || profile.OverallScore != baseline.OverallScore || profile.OverallLevel != baseline.OverallLevel {
		t.Fatalf("model availability altered static finding assessment: before=%+v after=%+v", baseline, profile)
	}
	// Genuine code/coverage limits still mark a scoped-model-independent run
	// as incomplete and keep the evidence-aware conservative risk cap: a
	// confirmed CRITICAL verdict earns the raised ceiling, everything else
	// stays at the default cap.
	r.CodeRecovery = &types.CodeRecoverySummary{Status: "incomplete", UnresolvedSources: 1}
	profile = ComputeResultProfile(r)
	if !profile.Inconclusive || profile.OverallScore > evidenceCap(r) {
		t.Fatalf("unresolved code was not retained as a limitation: %+v", profile)
	}
}

// A well-corroborated critical verdict (high confidence, complete run) keeps
// its CRITICAL level.
func TestCompleteRunKeepsCritical(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Findings = append(r.Findings,
		profileFinding(finding.KindMalware, "RAT", "reverse_shell", "critical"))
	r.Hotspots = []types.Hotspot{{
		Path: "a.smali", Score: 90, MatchCount: 10, CriticalCount: 10,
		DecisionPoints: []types.DecisionPoint{{Confidence: 0.9}, {Confidence: 0.95}},
	}}
	p := ComputeResultProfile(r)
	if p.Inconclusive || p.OverallLevel != "CRITICAL" {
		t.Fatalf("confirmed critical downgraded: %#v", p)
	}
}

func TestUnresolvedEmbeddedCodeIsUnknownWithoutRiskEvidence(t *testing.T) {
	result := types.NewAnalysisResult("shell.apk")
	result.CodeRecovery = &types.CodeRecoverySummary{Status: "incomplete", UnresolvedSources: 1}
	for _, saved := range []interface{}{nil, RiskProfile{OverallLevel: "SAFE"}, &RiskProfile{OverallLevel: "SAFE"}, map[string]interface{}{"overall_score": 0, "overall_level": "SAFE"}} {
		result.RiskProfile = saved
		if profile, ok := ResultProfile(result); !ok || !profile.Inconclusive || profile.OverallLevel != "UNKNOWN" || profile.OverallScore != 0 {
			t.Fatalf("unresolved shell reported safe: %+v / %v", profile, ok)
		}
	}
	result.CodeRecovery = &types.CodeRecoverySummary{Status: "analyzed", NativePayloads: 1}
	if profile := ComputeResultProfile(result); profile.OverallLevel != "SAFE" {
		t.Fatal("ordinary recovered code increased risk")
	}
}

func TestPartialCoverageSeparatesMalwareAndSecurity(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.Coverage.LimitReached = true
	if p := ComputeResultProfile(r); p.OverallLevel != "UNKNOWN" {
		t.Fatalf("partial empty scan: %s", p.OverallLevel)
	}
	for i := 0; i < 4; i++ {
		r.Findings = append(r.Findings,
			profileFinding(finding.KindMalware, "MALWARE", fmt.Sprintf("mal.%d", i), "critical"),
			profileFinding(finding.KindVulnerability, "SECURITY", fmt.Sprintf("sec.%d", i), "critical"))
	}
	p := ComputeResultProfile(r)
	if p.Scores.Malware != 92 || p.Scores.Vulnerabilities != 84 || p.Categories[CatSecurity].Score100 != 84 || p.OverallScore != 92 {
		t.Fatalf("unexpected mixed profile: %+v / %+v", p.Scores, p.Categories)
	}
}
