package report

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestIconServiceQueryExcludedFromIOCsButEndpointAndBlacklistSurvive(t *testing.T) {
	const icon = "https://img.icons8.com/?size=96&id=zB8j6RfneRmV&format=png"
	r := types.NewAnalysisResult("fixture.apk")
	r.Files["assets/method.html"] = &types.FileAnalysis{Path: "assets/method.html", NetworkReferences: []types.NetworkReference{{URL: icon, Line: 116, Source: "icon-service image request"}}}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(items) != 1 || items[0].Role != "Static asset reference" || len(buildStaticIntelligence(r, items).IOCs) != 0 {
		t.Fatalf("icon became IOC or inventory lost: %+v", items)
	}
	// Browser helpers serialize detector matches without FileAnalysis refs.
	r.Files["assets/method.html"].NetworkReferences = nil
	r.Files["assets/method.html"].Matches = []types.Match{{Categorized: types.Categorized{Category: types.CategoryNetwork}, Pattern: icon, Metadata: map[string]string{"rule_id": "network.static_asset_reference", "finding_kind": "inventory"}}}
	items = NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(items) != 1 || len(buildStaticIntelligence(r, items).IOCs) != 0 {
		t.Fatalf("helper icon inventory lost or became IOC: %+v", items)
	}
	r.Files["assets/method.html"].NetworkReferences = []types.NetworkReference{{URL: icon}}
	// A separate concrete request in the same HTML file must outrank the icon.
	r.Files["assets/method.html"].Matches = []types.Match{{Categorized: types.Categorized{Category: types.CategoryServerCheck}, Metadata: map[string]string{"host": "img.icons8.com"}}}
	r.Files["assets/method.html"].NetworkReferences = append(r.Files["assets/method.html"].NetworkReferences, types.NetworkReference{URL: "https://img.icons8.com/api/upload?data=otp", Line: 120})
	items = NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if got := buildStaticIntelligence(r, items).IOCs; len(got) != 1 || got[0].Value != "img.icons8.com" {
		t.Fatalf("same-host endpoint disappeared: %+v", got)
	}
	// A non-image URL from another source remains independent as well.
	delete(r.Files, "assets/method.html")
	r.Files["smali/app/Net.smali"] = &types.FileAnalysis{Path: "smali/app/Net.smali", IsAppCode: true, NetworkReferences: []types.NetworkReference{{URL: "https://img.icons8.com/?data=otp"}}}
	items = NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(buildStaticIntelligence(r, items).IOCs) != 1 {
		t.Fatal("host-wide allowlist hid non-image request")
	}
	delete(r.Files, "smali/app/Net.smali")
	r.Files["assets/method.html"] = &types.FileAnalysis{Path: "assets/method.html", NetworkReferences: []types.NetworkReference{{URL: icon}}}
	r.ArtifactFindings = []types.ArtifactFinding{{Reason: "Malware domain: img.icons8.com (fixture blacklist hit)"}}
	items = NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(buildStaticIntelligence(r, items).IOCs) != 1 {
		t.Fatal("blacklist evidence was hidden by icon role")
	}
}

func TestIconRoleDoesNotHideIndependentControllerEvidence(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.Files["assets/method.html"] = &types.FileAnalysis{Path: "assets/method.html", NetworkReferences: []types.NetworkReference{{URL: "https://img.icons8.com/?size=96&id=zB8j6RfneRmV&format=png"}}}
	r.Findings = []finding.Finding{{RuleID: "recovered.stage_endpoints", Evidence: []finding.Evidence{{Type: "recovered_endpoint", Snippet: "https://img.icons8.com/controller", Location: finding.Location{File: "recovered/Net.smali", Line: 20}}}}}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if got := buildStaticIntelligence(r, items).IOCs; len(got) != 1 || got[0].Value != "img.icons8.com" {
		t.Fatalf("controller evidence disappeared: %+v", got)
	}
}
