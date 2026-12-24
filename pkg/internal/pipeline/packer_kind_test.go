package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Only corroborated packing enters the malware domain, as a heuristic.
// A single marker is inventory; W+X posture remains separate hardening.
func TestPackerFindingsRouteByEvidence(t *testing.T) {
	mk := func(id, category, assessment string) types.ArtifactFinding {
		return types.ArtifactFinding{
			Path: "sample.exe", Severity: types.SeverityHigh,
			Reason: "[" + category + "] title",
			Stages: []string{"native-id: " + id, "native-category: " + category, "native-assessment: " + assessment},
		}
	}
	for _, tc := range []struct {
		id, category, assessment string
		want                     finding.Kind
	}{
		{"packer-rwx-section", "dynamic_code", "behavior", finding.KindInventory},
		{"packer-virtual-only-exec", "dynamic_code", "behavior", finding.KindInventory},
		{"packer-enigma-protector", "dynamic_code", "behavior", finding.KindInventory},
		{"pe-section-entropy", "embedded_payload", "behavior", finding.KindInventory},
		{"pe-large-overlay", "packing", "behavior", finding.KindInventory},
		{"pe-rar5-overlay", "format", "inventory", finding.KindInventory},
		{"packer-pe-corroborated", "packing", "capability", finding.KindInventory},
		{"packer-pe-corroborated", "packing", "evasion", finding.KindMalware},
		{"wx-section", "hardening", "hardening", finding.KindHardening},
		{"wx-section", "dynamic_code", "behavior", finding.KindHardening},
		{"packer-rwx-section", "dynamic_code", "inventory", finding.KindInventory},
	} {
		item := typedFindingFromArtifact(mk(tc.id, tc.category, tc.assessment))
		if item.Kind != tc.want {
			t.Errorf("%s/%s: kind=%s want %s (sev=%s)", tc.id, tc.assessment, item.Kind, tc.want, item.Severity)
		}
		if tc.want == finding.KindInventory && item.Severity != "info" {
			t.Errorf("%s: contextual evidence must not score, got %s", tc.id, item.Severity)
		}
		if tc.want == finding.KindMalware && (item.Category != string(types.CategoryAntiAnalysis) || item.Explanation == nil || item.Explanation.Status != "heuristic") {
			t.Errorf("%s: expected an evasion heuristic, got %+v", tc.id, item)
		}
	}
}
