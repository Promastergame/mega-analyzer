package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Structural packer tells are evasion capabilities of the binary itself:
// they belong to Malware, not Vulnerabilities. W+X posture stays
// hardening so the same sections are not double-counted.
func TestPackerFindingsRouteToMalwareKind(t *testing.T) {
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
		{"packer-rwx-section", "dynamic_code", "behavior", finding.KindMalware},
		{"packer-virtual-only-exec", "dynamic_code", "behavior", finding.KindMalware},
		{"packer-enigma-protector", "dynamic_code", "behavior", finding.KindMalware},
		{"pe-section-entropy", "embedded_payload", "behavior", finding.KindMalware},
		{"wx-section", "hardening", "hardening", finding.KindHardening},
		{"wx-section", "dynamic_code", "behavior", finding.KindHardening},
		{"packer-rwx-section", "dynamic_code", "inventory", finding.KindInventory},
	} {
		item := typedFindingFromArtifact(mk(tc.id, tc.category, tc.assessment))
		if item.Kind != tc.want {
			t.Errorf("%s/%s: kind=%s want %s (sev=%s)", tc.id, tc.assessment, item.Kind, tc.want, item.Severity)
		}
	}
}
