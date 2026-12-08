package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestNetworkInventorySurvivesSDKMatchSuppression(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Files["smali/com/unity3d/Config.smali"] = &types.FileAnalysis{
		SmaliClass: &types.SmaliClass{Methods: []types.SmaliMethod{{StringConsts: []types.StringConstant{{Value: "https://sdk.example.org/config?secret=omit", SourceLocation: types.SourceLocation{Line: 12}}}}}},
	}
	r.Files["smali/app/Loader.smali"] = &types.FileAnalysis{RecoveredStrings: []string{"https://decoded.example.es/api?token=omit", "controller.example.org", "http://www.jpg"}}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(items) != 3 {
		t.Fatalf("literal inventory missing or polluted: %+v", items)
	}
	for _, item := range items {
		if strings.Contains(item.Value, "omit") {
			t.Fatal("URL query leaked")
		}
		if item.Value == "sdk.example.org" && (!strings.HasSuffix(item.File, ":12") || item.Recovered) {
			t.Fatalf("source lost: %+v", item)
		}
		if item.Value == "decoded.example.es" && !item.Recovered {
			t.Fatalf("plaintext provenance lost: %+v", item)
		}
	}
	intelligence := buildStaticIntelligence(r, items)
	if len(intelligence.IOCs) < 3 {
		t.Fatalf("literal hosts did not reach IOCs: %+v", intelligence.IOCs)
	}
}

func TestBrotliStringDictionaryIsNotLiteralNetworkInventory(t *testing.T) {
	file := &types.FileAnalysis{Path: "classes.dex!/smali/org/brotli/dec/Dictionary$DataHolder2.smali", RecoveredStrings: []string{"https://noise.example.es"},
		SmaliClass: &types.SmaliClass{Fields: []types.SmaliField{{Value: `"http://dictionary.example.br"`}}},
	}
	if len(literalNetworkReferences(file)) != 0 {
		t.Fatal("compression dictionary became network inventory")
	}
}

func TestBrotliDictionaryMatchesAreNotNetworkInventory(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Files["smali/org/brotli/dec/Dictionary$DataHolder2.smali"] = &types.FileAnalysis{
		Path:    "smali/org/brotli/dec/Dictionary$DataHolder2.smali",
		Matches: []types.Match{{Categorized: types.Categorized{Category: types.CategoryNetworkEndpoint}, Pattern: "http://www.example.click/path", Text: "http://www.example.click/path"}},
	}
	if got := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators(); len(got) != 0 {
		t.Fatalf("compression dictionary match became network inventory: %+v", got)
	}
}

func TestDecodedEndpointCandidateReachesIOCWithoutInventingSelectedURL(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Files["app/Config.smali"] = &types.FileAnalysis{RecoveredArtifacts: []types.RecoveredArtifact{
		{Kind: "endpoint_config_candidate", Preview: "controller.example.es:8443", SourceLine: 15},
		{Kind: "endpoint_url_template", Preview: "https://{pool_entry}/api", SourceLine: 20},
	}}
	hosts := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	intelligence := buildStaticIntelligence(r, hosts)
	if len(intelligence.IOCs) != 1 || intelligence.IOCs[0].Value != "controller.example.es" {
		t.Fatalf("concrete decoded candidate was lost or unresolved template became an IOC: %+v", intelligence.IOCs)
	}
}
