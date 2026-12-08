package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestArtifactCardsKeepFixedHeadingsAndCompleteDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name, title, reason, detail, rule string
		stages                            []string
		kind                              finding.Kind
		severity                          string
	}{
		{name: "damaged archive", title: "APK non-resource entries skipped",
			reason: "[ARCHIVE_NONRESOURCE_ENTRIES_SKIPPED] Omitted 3 non-resource APK entries (0 marked as encrypted, 3 other integrity/decoding failures). The remaining readable files were analyzed; archive coverage is incomplete.",
			detail: "3 other integrity/decoding failures", rule: "archive.nonresource_entries_skipped", kind: finding.KindInventory, severity: "info"},
		{name: "encrypted archive", title: "APK non-resource entries skipped",
			reason: "[ARCHIVE_NONRESOURCE_ENTRIES_SKIPPED] Omitted 4 non-resource APK entries (2 marked as encrypted, 2 other integrity/decoding failures). The remaining readable files were analyzed; archive coverage is incomplete.",
			detail: "2 marked as encrypted", rule: "archive.nonresource_entries_skipped", kind: finding.KindMalware, severity: "medium"},
		{name: "legacy native entropy", title: "ELF section entropy measurement",
			reason: "[inventory] ELF section entropy measurement: A section region has high Shannon entropy. This measurement alone does not establish packing, encryption, an executable payload or malicious behavior. (Evidence: section=\".data\"; peak_window_entropy=7.999/8)",
			detail: "does not establish packing", rule: "native.elf-section-entropy-measurement", stages: []string{"native-id: elf-section-entropy-measurement", "native-assessment: inventory"}, kind: finding.KindInventory, severity: "info"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			artifact := types.ArtifactFinding{Path: "fixture.apk", Reason: tc.reason, Severity: types.SeverityMedium, Stages: tc.stages}
			item := typedFindingFromArtifact(artifact)
			if item.Title != tc.title || item.RuleID != tc.rule || item.Kind != tc.kind || item.Severity != tc.severity {
				t.Fatalf("card heading or assessment changed: %+v", item)
			}
			if !strings.Contains(item.Description, tc.detail) || strings.Contains(item.Description, "ARCHIVE_") || strings.Contains(item.Description, "(Evidence:") {
				t.Fatalf("diagnostic body lost or mixed with technical metadata: %+v", item)
			}
			if len(item.Evidence) != 1 || item.Evidence[0].Snippet != tc.reason {
				t.Fatalf("original diagnostics lost: %+v", item.Evidence)
			}
			result := types.NewAnalysisResult("")
			result.ArtifactFindings = []types.ArtifactFinding{artifact}
			stale := item
			stale.Title, stale.Description = tc.reason, tc.reason
			result.Findings = []finding.Finding{stale}
			RefreshTypedFindings(result)
			RefreshTypedFindings(result)
			if len(result.Findings) != 1 || result.Findings[0].Title != tc.title || result.Findings[0].Occurrences != 1 {
				t.Fatalf("refresh restored a stale heading or duplicated the card: %+v", result.Findings)
			}
		})
	}
}

func TestArtifactCardKeepsExplicitHeadingAndDescription(t *testing.T) {
	artifact := types.ArtifactFinding{Path: "lib/arm64-v8a/a.so", Title: "ELF section entropy measurement", Description: "Measured entropy; packing is unverified.",
		Reason: "[inventory] unstructured legacy diagnostic", Stages: []string{"native-id: elf-section-entropy-measurement", "native-assessment: inventory"}}
	item := typedFindingFromArtifact(artifact)
	if item.Title != artifact.Title || item.Description != artifact.Description || item.Evidence[0].Snippet != artifact.Reason {
		t.Fatalf("explicit scanner heading/body or legacy evidence changed: %+v", item)
	}
}
