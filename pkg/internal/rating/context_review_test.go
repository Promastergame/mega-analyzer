package rating

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestContextualInventoryDoesNotImplySafetyOrIncreaseScore(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	item := profileFinding(finding.KindInventory, "DYNAMIC_LOAD", "runtime_module", "info")
	r.Findings = []finding.Finding{item}
	if p := ComputeResultProfile(r); p.OverallLevel != "SAFE" {
		t.Fatalf("ordinary API inventory changed assessment: %+v", p)
	}
	item.Explanation = &finding.Explanation{Status: "needs_context"}
	r.Findings = []finding.Finding{item}
	if p := ComputeResultProfile(r); p.OverallLevel != "REVIEW" || p.OverallScore != 0 || p.Inconclusive {
		t.Fatalf("context review lost or given a numeric risk: %+v", p)
	}
	item.Evidence = nil
	r.Findings = []finding.Finding{item}
	if p := ComputeResultProfile(r); p.OverallLevel == "REVIEW" {
		t.Fatal("unsupported label alone generated behavioral review")
	}
	item = profileFinding(finding.KindInventory, "privacy", "device_post", "info")
	item.Explanation = &finding.Explanation{Status: "candidate"}
	r.Findings = []finding.Finding{item}
	r.CodeRecovery = &types.CodeRecoverySummary{Status: "incomplete", UnresolvedSources: 1}
	if p := ComputeResultProfile(r); p.OverallLevel != "UNKNOWN" || !p.Inconclusive {
		t.Fatalf("context hid unresolved code: %+v", p)
	}
	r.CodeRecovery = nil
	r.Findings = append(r.Findings, profileFinding(finding.KindMalware, "MALWARE", "verified_behavior", "high"))
	if p := ComputeResultProfile(r); p.OverallLevel != "HIGH" || p.OverallScore == 0 {
		t.Fatalf("context weakened a scored finding: %+v", p)
	}
}
