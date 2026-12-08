package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestMalformedZIP64RecoveryArtifactPreservesTamperingEvidence(t *testing.T) {
	for _, marker := range []string{malformedZIP64Marker, emptyZIP64Marker} {
		for _, payload := range []string{"", `Examples: ["okhttp3/internal/decoy.class"]`} {
			reason := marker + " Recovered 241 central-directory entries."
			item := typedFindingFromArtifact(types.ArtifactFinding{
				Path: "fixture.apk", Reason: reason, Severity: types.SeverityHigh, Payload: payload,
			})
			if item.RuleID != archiveMalformedZIP64RecoveryRule || item.Kind != finding.KindMalware || item.Severity != "medium" {
				t.Fatalf("ZIP64 parser discrepancy misclassified: %+v", item)
			}
			if item.Category != string(types.CategoryAntiAnalysis) || strings.Contains(item.Title, "ARCHIVE_") || strings.Contains(item.Description, "ARCHIVE_") || strings.Contains(item.Description, "decoy.class") {
				t.Fatalf("technical evidence leaked into the title or summary: %+v", item)
			}
			if len(item.Locations) != 1 || item.Locations[0].File != "fixture.apk" {
				t.Fatalf("ZIP64 evidence location lost: %+v", item.Locations)
			}
			if len(item.Evidence) != 1 || !strings.Contains(item.Evidence[0].Snippet, marker) || !strings.Contains(item.Evidence[0].Snippet, "241") || (payload != "" && !strings.Contains(item.Evidence[0].Snippet, "decoy.class")) {
				t.Fatalf("ZIP64 entry evidence lost: %+v", item.Evidence)
			}
			if item.Explanation == nil || item.Explanation.Status != "heuristic" || len(item.Explanation.Limitations) == 0 || len(item.CWE) != 0 {
				t.Fatalf("ZIP64 recovery was treated as a verified vulnerability: %+v", item)
			}
		}
	}
}

func TestZIP64RecoveryMetadataProducesOneMeasuredObservation(t *testing.T) {
	result := types.NewAnalysisResult("")
	result.Run = &types.RunMetadata{APKArchive: &types.APKArchiveInfo{
		MalformedZIP64ExtraEntries: 241, MalformedZIP64ExtraEntryNames: []string{"okhttp3/internal/decoy.class"},
		EmptyZIP64Entries: 220, EmptyZIP64EntryNames: []string{"assets/empty-decoy"},
	}}
	items := apkArchiveObservations(result)
	if len(items) != 1 {
		t.Fatalf("expected one ZIP64 recovery with its measured subset: %+v", items)
	}
	item := items[0]
	if item.RuleID != archiveMalformedZIP64RecoveryRule || item.Severity != "medium" || !strings.Contains(item.Description, "241") || !strings.Contains(item.Description, "220") || strings.Contains(item.Description, "decoy") {
		t.Fatalf("recovery metadata lost its counts or expanded names into the summary: %+v", item)
	}
	if len(item.Evidence) != 1 || !strings.Contains(item.Evidence[0].Snippet, "okhttp3/internal/decoy.class") || !strings.Contains(item.Evidence[0].Snippet, "assets/empty-decoy") {
		t.Fatalf("representative ZIP64 names lost: %+v", item.Evidence)
	}
	result.Run.APKArchive = &types.APKArchiveInfo{}
	if items = apkArchiveObservations(result); len(items) != 0 {
		t.Fatalf("clean archive produced recovery indicators: %+v", items)
	}
}

func TestZIP64RecoveryMetadataDoesNotDuplicateExtractorArtifacts(t *testing.T) {
	result := types.NewAnalysisResult("")
	result.Run = &types.RunMetadata{APKArchive: &types.APKArchiveInfo{
		MalformedZIP64ExtraEntries: 241, EmptyZIP64Entries: 220,
	}}
	result.ArtifactFindings = []types.ArtifactFinding{
		{Path: "fixture.apk", Severity: types.SeverityMedium, Reason: "[ARCHIVE_MALFORMED_ZIP64_EXTRA_RECOVERED] Recovered 241 entries."},
		{Path: "fixture.apk", Severity: types.SeverityMedium, Reason: "[ARCHIVE_EMPTY_ZIP64_ENTRIES_RECOVERED] Recovered 220 entries."},
	}
	if items := apkArchiveObservations(result); len(items) != 0 {
		t.Fatalf("extractor artifacts duplicated as outer metadata: %+v", items)
	}
	RefreshTypedFindings(result)
	RefreshTypedFindings(result)
	if len(result.Findings) != 1 || !strings.Contains(result.Findings[0].Description, "241") || !strings.Contains(result.Findings[0].Description, "220") {
		t.Fatalf("recovery artifacts duplicated during report refresh: %+v", result.Findings)
	}
	for _, item := range result.Findings {
		if len(item.Locations) != 1 || item.Locations[0].File != "fixture.apk" || item.Occurrences != 1 {
			t.Fatalf("artifact path or count changed during report refresh: %+v", item)
		}
	}
}

func TestZIP64RecoveryExamplesAreBoundedWithoutDroppingMetadata(t *testing.T) {
	info := &types.APKArchiveInfo{MalformedZIP64ExtraEntries: 241, EmptyZIP64Entries: 220}
	for i := 0; i < 64; i++ {
		info.MalformedZIP64ExtraEntryNames = append(info.MalformedZIP64ExtraEntryNames, strings.Repeat("x", 512))
		info.EmptyZIP64EntryNames = append(info.EmptyZIP64EntryNames, strings.Repeat("y", 512))
	}
	result := types.NewAnalysisResult("")
	result.Run = &types.RunMetadata{APKArchive: info}
	items := apkArchiveObservations(result)
	if len(items) != 1 || len(items[0].Description) > 200 || len(items[0].Evidence[0].Snippet) > 1024 || strings.Count(items[0].Evidence[0].Snippet, `"`) > 6 {
		t.Fatalf("unbounded ZIP64 display: %+v", items)
	}
	if len(info.MalformedZIP64ExtraEntryNames) != 64 || len(info.MalformedZIP64ExtraEntryNames[0]) != 512 || len(info.EmptyZIP64EntryNames) != 64 {
		t.Fatal("raw recovery inventory was truncated")
	}
}

func TestZIP64RecoveryDoesNotMergeDifferentContainers(t *testing.T) {
	artifacts := []types.ArtifactFinding{
		{Path: "outer.apk", Reason: malformedZIP64Marker + " Recovered 241 entries."},
		{Path: "inner.apk", Reason: emptyZIP64Marker + " Recovered 2 entries."},
	}
	if items := coalesceZIP64RecoveryArtifacts(artifacts); len(items) != 2 {
		t.Fatalf("independent ZIP containers were merged: %+v", items)
	}
}

func TestZIP64RecoveryEvidenceBoundsEscapedAndUnicodeNames(t *testing.T) {
	names := []string{strings.Repeat("\\\"", 300), strings.Repeat("😀", 300), strings.Repeat("\x00\u202e", 300)}
	artifact := newZIP64RecoveryArtifact("fixture.apk", 241, 220, names)
	item, ok := typedZIP64RecoveryArtifact(artifact)
	if !ok || len(item.Evidence) != 1 || len(item.Evidence[0].Snippet) > 1024 || strings.ContainsRune(item.Evidence[0].Snippet, '\x00') || strings.ContainsRune(item.Evidence[0].Snippet, '\u202e') {
		t.Fatalf("escaped or Unicode name bypassed the evidence bound: %+v", item)
	}
}

func TestMalformedZIP64RecoveryRemainsDistinctFromArchiveDamage(t *testing.T) {
	item := typedFindingFromArtifact(types.ArtifactFinding{
		Path: "fixture.apk", Reason: "[ARCHIVE_NONRESOURCE_ENTRIES_SKIPPED] 1 entry failed its CRC check (0 marked as encrypted)",
		Severity: types.SeverityMedium,
	})
	if item.Kind != finding.KindInventory || item.Severity != "info" || item.RuleID == "archive.malformed_zip64_extra_recovered" {
		t.Fatalf("ordinary archive corruption became a tampering finding: %+v", item)
	}
}
