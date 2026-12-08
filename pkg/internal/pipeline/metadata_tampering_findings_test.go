package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestMetadataTamperingRemainsDistinctFromVulnerabilities(t *testing.T) {
	for _, tc := range []struct{ reason, rule string }{
		{"[SPOOFED_SBOM_METADATA] Rejected 258 invalid metadata files.", "sbom.spoofed_metadata"},
		{"[ARCHIVE_LONG_ENTRY_NAMES] 4 ZIP entry names exceed 256 bytes.", "archive.long_entry_names"},
	} {
		item := typedFindingFromArtifact(types.ArtifactFinding{Path: "metadata", Reason: tc.reason, Severity: types.SeverityMedium, Payload: "bounded names"})
		if item.RuleID != tc.rule || item.Kind != finding.KindMalware || item.Severity != "medium" || len(item.CWE) != 0 {
			t.Fatalf("metadata anomaly became an application vulnerability: %+v", item)
		}
		if item.Explanation == nil || item.Explanation.Status != "heuristic" || len(item.Explanation.Limitations) == 0 {
			t.Fatal("metadata anomaly lost heuristic limits")
		}
	}
	item := typedFindingFromArtifact(types.ArtifactFinding{Path: "medium/SBOM.md", Reason: "SBOM inventory: 60 dependencies identified.", Severity: types.SeverityInfo})
	if item.RuleID != "sbom.inventory" || item.Kind != finding.KindInventory || item.Severity != "info" {
		t.Fatalf("ordinary dependency inventory misclassified: %+v", item)
	}
}
