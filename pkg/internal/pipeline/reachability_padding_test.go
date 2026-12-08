package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestManifestEntriesSurviveEarlierPaddingAtGraphLimit(t *testing.T) {
	r := types.NewAnalysisResult("")
	r.AppPackage = "com.example.app"
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app"><application android:name=".App"/></manifest>`}}
	r.Files["a-padding.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "Laabab/Pad;", Methods: []types.SmaliMethod{{Name: "a"}, {Name: "b"}, {Name: "c"}}}}
	entry := &types.SmaliMethod{Name: "onCreate", ReturnType: "V", Invokes: []types.Invoke{{Class: "Lcom/example/app/Worker;", Method: "work", ReturnType: "V"}}}
	r.Files["z-app.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "Lcom/example/app/App;", Methods: []types.SmaliMethod{*entry}}}
	work := &types.SmaliMethod{Name: "work", ReturnType: "V"}
	r.Files["z-work.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "Lcom/example/app/Worker;", Methods: []types.SmaliMethod{*work}}}
	r.Findings = []finding.Finding{{Locations: []finding.Location{{File: "z-app.smali", Method: "onCreate"}}}, {Locations: []finding.Location{{File: "z-work.smali", Method: "work"}}}}
	graph := buildManifestReachabilityBounded(r, 2)
	if !graph.Truncated || len(graph.MethodPaths[reachKey("z-app.smali", entry)]) == 0 || len(graph.MethodPaths[reachKey("z-work.smali", work)]) == 0 {
		t.Fatalf("entry path lost to padding or truncation hidden: %+v", graph)
	}
}

func TestValidatedPaddingGraphKeepsReferencedAndInheritedClasses(t *testing.T) {
	r := types.NewAnalysisResult("")
	for _, name := range []string{"Unused", "Called", "Inherited"} {
		r.Files[name] = &types.FileAnalysis{TrivialPadding: true, SmaliClass: &types.SmaliClass{Name: "Ltest/" + name + ";", SuperClass: "Ljava/lang/Object;", Methods: []types.SmaliMethod{{Name: "value", ReturnType: "I"}}}}
	}
	r.Files["Real"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "Ltest/Real;", SuperClass: "Ltest/Inherited;", Methods: []types.SmaliMethod{{Name: "work", ReturnType: "V", Invokes: []types.Invoke{{Class: "Ltest/Called;", Method: "value", ReturnType: "I"}}}}}}
	graph := buildManifestReachabilityBounded(r, 3)
	if graph.PrunedTrivialMethods != 1 || graph.Methods != 3 || graph.Truncated {
		t.Fatalf("referenced families lost or irrelevant padding filled graph: %+v", graph)
	}
	r.Files["Unused"].TrivialPadding = false
	graph = buildManifestReachabilityBounded(r, 3)
	if !graph.Truncated || graph.PrunedTrivialMethods != 0 {
		t.Fatal("unvalidated code was pruned by its name")
	}
}
