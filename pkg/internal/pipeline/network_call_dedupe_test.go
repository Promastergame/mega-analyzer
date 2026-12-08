package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestDedupeLegacyNetworkCallSitesCollapsesLocationEchoes(t *testing.T) {
	const path = "recovered/payload.dex#code/com/example/Repo.smali"
	makeFinding := func(line int, class, method, snippet string) finding.Finding {
		return finding.FromLegacy(finding.LegacyInput{
			RuleID: "legacy.network_call.fixture", Kind: finding.KindInventory,
			Category: string(types.CategoryNetworkCall), Title: "Network API references",
			Severity: "info", EvidenceType: "API_call", Evidence: snippet,
			Location: finding.Location{File: path, Line: line, Class: class, Method: method},
		})
	}

	plain := makeFinding(856, "", "", "invoke-virtual {...}, Lokhttp3/OkHttpClient;->newCall(...)")
	rich := makeFinding(856, "com.example.Repo", "sync", "invoke-virtual {...}, Lokhttp3/OkHttpClient;->newCall(...)")
	line2076 := makeFinding(2076, "com.example.Repo", "criticalApi", "invoke-virtual {...}, Lokhttp3/OkHttpClient;->newCall(...)")
	line3464 := makeFinding(3464, "com.example.Repo", "panelApi", "invoke-virtual {...}, Lokhttp3/OkHttpClient;->newCall(...)")
	grouped := line2076
	grouped.Locations = []finding.Location{line2076.Locations[0], line3464.Locations[0]}
	grouped.Evidence = append(grouped.Evidence, line3464.Evidence[0])

	got := dedupeLegacyNetworkCallSites([]finding.Finding{plain, rich, line2076, line3464, grouped})
	if len(got) != 3 {
		t.Fatalf("got %d findings, want one per call site: %+v", len(got), got)
	}
	for _, item := range got {
		if len(item.Locations) != 1 {
			t.Errorf("call site has duplicate locations: %+v", item.Locations)
		}
		if item.Occurrences != 1 {
			t.Errorf("duplicate detector echoes inflated occurrence count: %d", item.Occurrences)
		}
		if item.Locations[0].Line == 856 && (item.Locations[0].Method != "sync" || len(item.Evidence) != 1) {
			t.Errorf("richer call-site evidence was not retained: %+v", item)
		}
		if item.Locations[0].Line == 2076 || item.Locations[0].Line == 3464 {
			if len(item.Evidence) != 1 || item.Evidence[0].Location.Line != item.Locations[0].Line {
				t.Errorf("grouped evidence leaked across call sites: %+v", item.Evidence)
			}
		}
	}
}

func TestTypedArtifactFindingShowsABICopyNoteOnce(t *testing.T) {
	const note = "(same finding in other ABI copies of this library)"
	item := typedFindingFromArtifact(types.ArtifactFinding{
		Path: "lib/arm64-v8a/libpayload.so", Severity: types.SeverityInfo,
		Reason: "[jni] JNI surface" + " " + note + " " + note + " " + note,
	})
	if item.Title == "" || strings.Contains(item.Title, note) || strings.Contains(item.Evidence[0].Snippet, note) {
		t.Fatalf("ABI note is repeated in title/evidence: %+v", item)
	}
	if item.Description != "[jni] JNI surface (same finding in other ABI copies of this library)" {
		t.Fatalf("description should retain one ABI note, got %q", item.Description)
	}
}
