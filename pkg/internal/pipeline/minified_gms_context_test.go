package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const gmsFixtureSource = "com.google.android.gms:play-services-ads@@24.2.0"

func gmsFixtureFile(class, source string, calls ...types.Invoke) *types.FileAnalysis {
	path := "smali/" + serviceClassDescriptor(class) + ".smali"
	base := types.Invoke{Class: "Lcom/google/android/gms/internal/ads/zzzz;", Method: "zza"}
	return &types.FileAnalysis{Path: path, IsAppCode: true,
		SmaliClass: &types.SmaliClass{Name: class, Source: source,
			Methods: []types.SmaliMethod{{Name: "a", Invokes: append([]types.Invoke{base}, calls...)}}},
		Matches: []types.Match{{SourceLocation: types.SourceLocation{File: path, Line: 3},
			Categorized: types.Categorized{Category: types.CategoryEmulatorDetection},
			Scored:      types.Scored{Score: 6}, Severity: types.SeverityMedium, Pattern: `"ranchu"`}},
	}
}

func TestMinifiedGMSMatchContextKeepsAppAndRuntimeProtection(t *testing.T) {
	r := types.NewAnalysisResult(t.TempDir())
	r.AppPackage = "app.demo"
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="app.demo" xmlns:android="http://schemas.android.com/apk/res/android"><application android:name="m.n.b"/></manifest>`}}
	sdk := gmsFixtureFile("m.n.a", gmsFixtureSource)
	app := gmsFixtureFile("m.n.b", gmsFixtureSource) // declared Application outside the app package
	runtime := gmsFixtureFile("m.n.c", gmsFixtureSource, types.Invoke{Class: "Ljava/lang/System;", Method: "load"})
	reference := gmsFixtureFile("m.n.d", "SourceFile")
	withoutLink := gmsFixtureFile("m.n.e", gmsFixtureSource)
	withoutLink.SmaliClass.Methods[0].Invokes = nil
	withoutLink.Matches[0].Pattern = "Build.FINGERPRINT"
	ownPackage := gmsFixtureFile("app.demo.a", gmsFixtureSource)
	for _, file := range []*types.FileAnalysis{sdk, app, runtime, reference, withoutLink, ownPackage} {
		r.Files[file.Path] = file
	}
	// An explicit behavior match in the SDK class is not a weak legacy token.
	sdk.Matches = append(sdk.Matches, types.Match{
		SourceLocation: types.SourceLocation{File: sdk.Path, Line: 7},
		Categorized:    types.Categorized{Category: types.CategoryDebugDetection},
		Scored:         types.Scored{Score: 8}, Severity: types.SeverityMedium,
		Pattern: "Landroid/os/Debug;->isDebuggerConnected", EvidenceType: "direct_call",
	})
	p := &Pipeline{config: config.DefaultConfig(), result: r, filter: filter.NewFilter()}
	p.runFPFilter()
	attributed := 0
	for _, cf := range r.FPFilterResults.ClassifiedFindings {
		if cf.SDKInfo != nil && cf.SDKInfo.Name == "play-services-ads" {
			attributed++
			if cf.Original.File != sdk.Path || cf.Original.Line != 3 || cf.Verdict != types.VerdictObservation {
				t.Fatalf("unexpected SDK attribution: %+v", cf)
			}
		}
	}
	if attributed != 1 || len(sdk.Matches) != 2 || !sdk.IsAppCode || sdk.IsLibrary {
		t.Fatalf("wanted one retained observation, no class suppression: sdk=%+v, output=%+v", sdk, r.FPFilterResults)
	}
	if item := typedFindingFromMatch(sdk.Matches[0], ""); item.Kind != finding.KindInventory || item.Severity != "info" {
		t.Fatalf("weak SDK marker counted as application hardening: %+v", item)
	}
	for _, match := range []types.Match{app.Matches[0], runtime.Matches[0], reference.Matches[0], withoutLink.Matches[0], ownPackage.Matches[0], sdk.Matches[1]} {
		if item := typedFindingFromMatch(match, ""); item.Kind != finding.KindHardening {
			t.Fatalf("independent protection marker was lost: %+v", item)
		}
	}
	RefreshTypedFindings(r)
	RefreshTypedFindings(r)
	count := 0
	for _, item := range r.Findings {
		if item.Kind == finding.KindInventory && strings.Contains(item.Description, "play-services-ads") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("inventory must remain attributed and deduplicated after refresh: %+v", r.Findings)
	}
}

func TestMinifiedGMSSuppressesNoSharedPackage(t *testing.T) {
	r := types.NewAnalysisResult(t.TempDir())
	for i := range 22 {
		file := gmsFixtureFile("m.n."+string(rune('a'+i)), "SourceFile")
		file.SmaliClass.PackageName = "m.n"
		// Existing structural classifiers see many short names and ordinary
		// library references; the GMS link must not turn the root into an SDK.
		file.SmaliClass.Methods[0].Invokes = append(file.SmaliClass.Methods[0].Invokes, types.Invoke{Class: "androidx.core.Helper", Method: "a"})
		r.Files[file.Path] = file
	}
	p := &Pipeline{result: r, filter: filter.NewFilter()}
	p.markObfuscatedLibraryPackages()
	p.markReferencedSDKPackages()
	for path, file := range r.Files {
		if file.IsLibrary || p.filter.ClassifyForPipeline(path).IsLibrary {
			t.Fatalf("GMS references incorrectly classified sibling %s as a library", path)
		}
	}
}
