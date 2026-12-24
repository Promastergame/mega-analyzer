package main

import (
	"slices"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const gnnGMSFixtureSource = "com.google.android.gms:play-services-ads-lite@@24.2.0"

func gnnScheduleTestFile(path, class, source string, extraInstructions int) *types.FileAnalysis {
	body := []string{"const/4 v0, 0", "if-eqz v0, :end", "return-void", ":end", "return-void"}
	for range extraInstructions {
		body = append([]string{"nop"}, body...)
	}
	return &types.FileAnalysis{Path: path, RelPath: path, IsAppCode: true,
		SmaliClass: &types.SmaliClass{Name: class, Source: source, Methods: []types.SmaliMethod{{
			Name: "work", ReturnType: "V", Body: body,
			Invokes: []types.Invoke{{Class: "Lcom/google/android/gms/ads/internal/zzz;", Method: "zza"}},
		}}}}
}

func TestGNNMinifiedSDKQueueKeepsEveryEligibleMethod(t *testing.T) {
	result := types.NewAnalysisResult("fixture")
	result.AppPackage = "app.demo"
	files := []*types.FileAnalysis{
		gnnScheduleTestFile("Sdk.smali", "q.a", gnnGMSFixtureSource, 50),
		gnnScheduleTestFile("App.smali", "app.demo.a", gnnGMSFixtureSource, 5),
		gnnScheduleTestFile("Application.smali", "q.b", gnnGMSFixtureSource, 8),
		gnnScheduleTestFile("Runtime.smali", "q.c", gnnGMSFixtureSource, 10),
		gnnScheduleTestFile("CallsAds.smali", "q.d", "SourceFile", 15),
		gnnScheduleTestFile("DataFlow.smali", "q.e", gnnGMSFixtureSource, 6),
		gnnScheduleTestFile("Evidence.smali", "q.f", gnnGMSFixtureSource, 6),
		gnnScheduleTestFile("NoLink.smali", "q.g", gnnGMSFixtureSource, 3),
		gnnScheduleTestFile("KnownLibrary.smali", "androidx.core.Lib", "SourceFile", 70),
		gnnScheduleTestFile("ViaGraph.smali", "q.h", gnnGMSFixtureSource, 4),
		gnnScheduleTestFile("recovered_code/Stage.smali", "q.i", gnnGMSFixtureSource, 4),
	}
	for _, file := range files {
		result.Files[file.Path] = file
	}
	result.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="app.demo" xmlns:android="http://schemas.android.com/apk/res/android"><application android:name="q.b"/></manifest>`}}
	files[3].SmaliClass.Methods[0].Invokes = append(files[3].SmaliClass.Methods[0].Invokes, types.Invoke{Class: "Ljava/lang/System;", Method: "load"})
	files[7].SmaliClass.Methods[0].Invokes = nil
	files[8].IsLibrary, files[8].IsAppCode = true, false
	result.DataFlows = []types.DataFlowFinding{{Path: []types.DataFlowStep{{File: "DataFlow.smali"}}}}
	result.Findings = []finding.Finding{{Kind: finding.KindHardening, Locations: []finding.Location{{File: "Evidence.smali"}}}}
	result.StaticReachability = &types.StaticReachability{MethodPaths: map[string][]string{
		"ViaGraph.smali\x00work()V": {"app.demo.Activity->onCreate()V", "q.h->work()V"},
	}}
	diagnostics, indices := newGNNDiagnostics(result, "")
	entries := scheduleGNNMethods(result, indices)
	if len(entries) != diagnostics.MethodsScheduled || diagnostics.LibraryMethodsSkipped != 1 {
		t.Fatalf("scope changed: scheduled=%d, diagnostics=%+v", len(entries), diagnostics)
	}
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		paths = append(paths, entry.path)
		if entry.diagnosticIndex < 0 || (entry.deferredSDK != "") != (entry.path == "Sdk.smali") {
			t.Fatalf("unexpected scheduling hint or diagnostic index: %+v", entry)
		}
	}
	want := []string{"CallsAds.smali", "Runtime.smali", "Application.smali", "DataFlow.smali", "Evidence.smali", "App.smali", "ViaGraph.smali", "recovered_code/Stage.smali", "NoLink.smali", "Sdk.smali"}
	if !slices.Equal(paths, want) {
		t.Fatalf("schedule=%v, want %v", paths, want)
	}
}
