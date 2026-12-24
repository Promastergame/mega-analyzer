package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestZIPShadowArtifactKeepsAntiAnalysisSeverity(t *testing.T) {
	for _, tc := range []struct {
		reason   string
		rule     string
		kind     finding.Kind
		severity string
	}{
		{"[ZIP_SHADOWED_CRITICAL_ENTRIES] Noncanonical critical paths: //classes.dex", "zip.shadowed_critical_entries", finding.KindMalware, "high"},
		{"[DECOY_ZIP_ENTRY] Excluded //assets/index.android.bundle", "zip.decoy_zip_entry", finding.KindInventory, "info"},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			item := typedFindingFromArtifact(types.ArtifactFinding{
				Path: "fixture.apk", Reason: tc.reason, Severity: types.SeverityHigh,
				Payload: "//classes.dex -> classes.dex",
			})
			if item.RuleID != tc.rule || item.Kind != tc.kind || item.Severity != tc.severity {
				t.Fatalf("archive evidence misclassified: %+v", item)
			}
			if item.Explanation == nil || len(item.Explanation.Limitations) == 0 || len(item.Evidence) == 0 {
				t.Fatalf("archive evidence or limitations missing: %+v", item)
			}
		})
	}
}
