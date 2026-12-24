package pipeline

import (
	"fmt"
	"reflect"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestCanonicalHotspotPrioritySurvivesRawDeduplication(t *testing.T) {
	path := "smali/app/Loader.smali"
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: "dropper_reflection_loading", Kind: finding.KindMalware,
		Category: string(types.CategoryMalware), Title: "Reflective code loading",
		Severity: "high", Location: finding.Location{File: path, Line: 30},
	})
	var scores []float64
	for _, rawCount := range []int{1, 6} {
		result := &types.AnalysisResult{
			Files:    map[string]*types.FileAnalysis{path: {Path: path, IsAppCode: true, Matches: make([]types.Match, rawCount)}},
			Hotspots: []types.Hotspot{{Path: path, Score: float64(rawCount * 10), MatchCount: rawCount}},
			// Repeated transports and multiple citations are still one finding.
			Findings: []finding.Finding{item, item},
		}
		result.Findings[1].Locations = []finding.Location{{File: path, Line: 40}}
		before := rating.ComputeResultProfile(result)
		prioritizeCanonicalHotspots(result)
		if len(result.Hotspots) != 1 || result.Hotspots[0].ActionableCount != 1 || result.Hotspots[0].StrongestSeverity != "HIGH" || result.Hotspots[0].MatchCount != rawCount {
			t.Fatalf("canonical evidence or raw statistics lost: %+v", result.Hotspots)
		}
		if !reflect.DeepEqual(before, rating.ComputeResultProfile(result)) {
			t.Fatal("review priority changed the global risk profile")
		}
		scores = append(scores, result.Hotspots[0].Score)
	}
	if scores[0] != scores[1] || scores[0] < 35 || scores[0] >= 50 {
		t.Fatalf("same HIGH evidence changed priority after raw deduplication: %v", scores)
	}
}

func TestCanonicalHotspotsPromoteFindingsOmittedByRawTopLimit(t *testing.T) {
	result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{}}
	for i := 0; i < 60; i++ {
		path := fmt.Sprintf("inventory/%02d.xml", i)
		result.Hotspots = append(result.Hotspots, types.Hotspot{Path: path, Score: 99, MatchCount: 200})
	}
	loader := "smali/app/Loader.smali"
	result.Files[loader] = &types.FileAnalysis{Path: loader, IsAppCode: true, Matches: []types.Match{{}}}
	result.Findings = []finding.Finding{finding.FromLegacy(finding.LegacyInput{
		RuleID: "dropper_dex_loading", Kind: finding.KindMalware, Severity: "high",
		Category: string(types.CategoryMalware), Location: finding.Location{File: loader, Line: 91},
	})}
	prioritizeCanonicalHotspots(result)
	if len(result.Hotspots) != 50 || result.Hotspots[0].Path != loader || result.Hotspots[0].ActionableCount != 1 {
		t.Fatalf("raw inventory hid the loader: %+v", result.Hotspots)
	}
	for _, hs := range result.Hotspots[1:] {
		if hs.Score >= result.Hotspots[0].Score || hs.ActionableCount != 0 {
			t.Fatalf("inventory was promoted above actionable evidence: %+v", hs)
		}
	}
}

func TestCanonicalHotspotsDoNotPromoteBareLoaderOrMediaObservation(t *testing.T) {
	path := "smali/app/Reference.smali"
	media := "assets/files/a-md/10634.mp4"
	result := &types.AnalysisResult{
		Hotspots: []types.Hotspot{{Path: path, Score: 70, MatchCount: 4}, {Path: media, Score: 78, MatchCount: 1}},
		Findings: []finding.Finding{
			finding.FromLegacy(finding.LegacyInput{RuleID: "loader.reference", Kind: finding.KindInventory, Severity: "high", Location: finding.Location{File: path}}),
			finding.FromLegacy(finding.LegacyInput{RuleID: "media.container", Kind: finding.KindInventory, Severity: "high", Location: finding.Location{File: media}}),
		},
	}
	prioritizeCanonicalHotspots(result)
	for _, hs := range result.Hotspots {
		if hs.ActionableCount != 0 || hs.StrongestSeverity != "" || hs.Score >= 20 {
			t.Fatalf("observation acquired actionable priority: %+v", hs)
		}
	}
}

func TestCanonicalHotspotsDoNotPromoteSupportingManifestPermissions(t *testing.T) {
	manifest := "AndroidManifest.xml"
	loader := "smali/app/Loader.smali"
	result := &types.AnalysisResult{
		Hotspots: []types.Hotspot{{Path: manifest, Score: 99, MatchCount: 30}, {Path: loader, Score: 12, MatchCount: 1}},
		Findings: []finding.Finding{finding.FromLegacy(finding.LegacyInput{
			RuleID: "dropper_dex_loading", Kind: finding.KindMalware, Severity: "high",
			Location: finding.Location{File: loader, Line: 91},
		})},
	}
	result.Findings[0].Locations = append(result.Findings[0].Locations, finding.Location{File: manifest, Line: 7})
	result.Findings[0].Evidence = []finding.Evidence{
		finding.NewEvidence("rule_api_call", "DexClassLoader invocation", "invoke-direct", finding.Location{File: loader, Line: 91}),
		finding.NewEvidence("rule_permission", "INTERNET prerequisite", "android.permission.INTERNET", finding.Location{File: manifest, Line: 7}),
	}
	prioritizeCanonicalHotspots(result)
	if result.Hotspots[0].Path != loader || result.Hotspots[0].ActionableCount != 1 || result.Hotspots[1].ActionableCount != 0 {
		t.Fatalf("supporting permission was attributed the loader's severity: %+v", result.Hotspots)
	}
	// A real manifest defect still establishes its own priority.
	result.Findings = append(result.Findings, finding.FromLegacy(finding.LegacyInput{
		RuleID: "manifest.provider_grant", Kind: finding.KindVulnerability, Severity: "critical",
		Location: finding.Location{File: manifest, Line: 30}, EvidenceType: "manifest_provider_configuration",
	}))
	prioritizeCanonicalHotspots(result)
	if result.Hotspots[0].Path != manifest || result.Hotspots[0].StrongestSeverity != "CRITICAL" || result.Hotspots[0].ActionableCount != 1 {
		t.Fatalf("real manifest vulnerability was suppressed: %+v", result.Hotspots)
	}
}

func TestRefreshTypedFindingsAlsoRefreshesCanonicalHotspotPriority(t *testing.T) {
	path := "smali/app/Loader.smali"
	result := &types.AnalysisResult{
		Files: map[string]*types.FileAnalysis{path: {Path: path, IsAppCode: true, Matches: []types.Match{{
			SourceLocation: types.SourceLocation{File: path, Line: 30},
			Categorized:    types.Categorized{Category: types.CategoryMalware}, Severity: types.SeverityHigh,
			Pattern: "verified payload loading chain", Metadata: map[string]string{"rule_id": "fixture.verified_payload_loading"},
		}}}},
		Hotspots: []types.Hotspot{{Path: path, Score: 12, MatchCount: 1}},
	}
	RefreshTypedFindings(result)
	if result.Hotspots[0].StrongestSeverity != "HIGH" || result.Hotspots[0].ActionableCount != 1 {
		t.Fatalf("late canonical conversion left stale raw hotspot: %+v", result.Hotspots)
	}
	first := result.Hotspots[0].Score
	RefreshTypedFindings(result)
	if result.Hotspots[0].Score != first || result.Hotspots[0].ActionableCount != 1 {
		t.Fatalf("repeated exports inflated hotspot priority: %+v", result.Hotspots)
	}
}

func TestCanonicalHotspotMovesExistingStrongestCategoryFirst(t *testing.T) {
	path := "smali/app/Loader.smali"
	result := &types.AnalysisResult{
		Hotspots: []types.Hotspot{{Path: path, Categories: []types.Category{types.CategoryCustomKeyword, types.CategoryMalware, types.CategoryDynamicLoad}}},
		Findings: []finding.Finding{finding.FromLegacy(finding.LegacyInput{
			RuleID: "dropper_dex_loading", Kind: finding.KindMalware, Severity: "high",
			Category: string(types.CategoryMalware), Location: finding.Location{File: path, Line: 91},
		})},
	}
	prioritizeCanonicalHotspots(result)
	want := []types.Category{types.CategoryMalware, types.CategoryCustomKeyword, types.CategoryDynamicLoad}
	if !reflect.DeepEqual(result.Hotspots[0].Categories, want) {
		t.Fatalf("strongest category stayed behind a keyword or was duplicated: %v", result.Hotspots[0].Categories)
	}
}
