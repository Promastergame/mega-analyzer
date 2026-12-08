package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

func TestQuietSDKNetworkLiteralReachesReportWithoutRisk(t *testing.T) {
	p := &Pipeline{config: config.DefaultConfig(), stats: NewPipelineStats(), result: types.NewAnalysisResult("fixture.apk")}
	path := "classes.dex!/smali/com/unity3d/Config.smali"
	file := &types.FileAnalysis{Path: path, IsLibrary: true, Type: types.FileTypeDex,
		SmaliClass: &types.SmaliClass{Name: "Lcom/unity3d/Config;", Methods: []types.SmaliMethod{{StringConsts: []types.StringConstant{{Value: "https://sdk.example.org/config"}}}}},
	}
	p.collectResult(file)
	if p.result.Files[path] == nil {
		t.Fatal("quiet address-bearing class was discarded")
	}
	if p.result.Stats.TotalMatches != 0 || p.stats.FindingsBearing.Load() != 0 {
		t.Fatal("address inventory became a finding")
	}
	view := report.NewViewBuilder(p.result, report.DefaultOptions()).Build()
	if len(view.NetworkIndicators) != 1 || view.NetworkIndicators[0].Value != "sdk.example.org" {
		t.Fatalf("SDK address inventory missing: %+v", view.NetworkIndicators)
	}
	file.SmaliClass.Methods[0].StringConsts[0].Value = "http://www.jpg"
	if hasNetworkInventoryLiterals(file) {
		t.Fatal("dictionary-shaped address passed inventory validation")
	}
}
