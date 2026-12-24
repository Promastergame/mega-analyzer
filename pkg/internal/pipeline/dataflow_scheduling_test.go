package pipeline

import (
	"context"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/dataflow"
	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/types"
)

func indexedFlowClass(t *testing.T, p *Pipeline, className, declarations string, sdk bool) *types.FileAnalysis {
	t.Helper()
	reader := parser.NewSmaliParser(".class public L" + className + ";\n.super Ljava/lang/Object;\n" + declarations)
	class, err := reader.Parse()
	if err != nil {
		t.Fatal(err)
	}
	path := "classes.dex#code/" + className + ".smali"
	file := &types.FileAnalysis{Path: path, IsLibrary: sdk, SmaliClass: class}
	for i := range class.Methods {
		m := &class.Methods[i]
		m.Body = reader.Lines()[m.LineStart-1 : m.LineEnd]
	}
	p.androidCodeIndex[path] = file
	// Mirror the production scan: known SDKs are in the Android index,
	// but are not directly recorded as data-flow inputs by the workers.
	if !sdk {
		p.graphInputs.addDataFlow(path, class)
	}
	return file
}

func TestDataFlowDefersKnownAndMinifiedSDKsBehindAmbiguousCode(t *testing.T) {
	cfg := dataflow.DefaultConfig()
	cfg.MaxMethods = 1
	p := &Pipeline{dataFlow: dataflow.NewProgram(cfg), result: types.NewAnalysisResult("fixture.apk"), androidCodeIndex: map[string]*types.FileAnalysis{}}
	p.result.AppPackage = "sample.app"
	body := `.method public static record()V
    .locals 3
    invoke-virtual {v2, v1}, Landroid/location/LocationManager;->getLastKnownLocation(Ljava/lang/String;)Landroid/location/Location;
    move-result-object v0
    invoke-static {v0}, Ljava/lang/String;->valueOf(Ljava/lang/Object;)Ljava/lang/String;
    move-result-object v0
    invoke-static {v1, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    return-void
.end method
`
	indexedFlowClass(t, p, "com/google/android/gms/ads/Known", body, true)
	minifiedBody := strings.Replace(body, "    return-void", "    invoke-static {}, Lcom/google/android/gms/internal/ads/zzzz;->zza()V\n    return-void", 1)
	minified := indexedFlowClass(t, p, "a/b/a", ".source \""+gmsFixtureSource+"\"\n"+minifiedBody, false)
	minified.IsAppCode = true // an ordinary fallback classification is not provenance
	ambiguous := indexedFlowClass(t, p, "z/z/Unknown", body, false)

	p.runDataFlow(context.Background())
	if flows := p.result.DataFlows; len(flows) != 1 || flows[0].Location.File != ambiguous.Path || flows[0].Category != "log_data_exposure" {
		t.Fatalf("expected ambiguous code before the known and minified Ads SDKs, got %+v", flows)
	}
	if stats := p.result.DataFlowStats; stats.MethodsDiscovered != 3 || stats.MethodsIndexed != 3 || stats.MethodsAnalyzed != 1 || stats.MethodsTruncated != 2 || !stats.LimitReached {
		t.Fatalf("the root cap must remain visible without dropping provenance: %+v", stats)
	}
}

func TestDataFlowKeepsSDKCallerAndFieldProvenanceAtTheMethodCap(t *testing.T) {
	cfg := dataflow.DefaultConfig()
	cfg.MaxMethods = 1
	p := &Pipeline{dataFlow: dataflow.NewProgram(cfg), result: types.NewAnalysisResult("fixture.apk"), androidCodeIndex: map[string]*types.FileAnalysis{}}
	p.result.AppPackage = "sample.app"
	const manifestPath = "AndroidManifest.xml"
	p.result.Files[manifestPath] = &types.FileAnalysis{Path: manifestPath, XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="sample.app" xmlns:android="http://schemas.android.com/apk/res/android"><application android:name="outside.pkg.Entry"/></manifest>`}}
	entry := indexedFlowClass(t, p, "outside/pkg/Entry", `.method public static record()V
    .locals 2
    sget-object v0, Landroidx/core/Writer;->last:Ljava/lang/String;
    invoke-static {v1, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    return-void
.end method
`, false)
	writer := indexedFlowClass(t, p, "androidx/core/Writer", `.method public static save(Ljava/lang/String;)V
    .locals 0
    sput-object p0, Landroidx/core/Writer;->last:Ljava/lang/String;
    return-void
.end method
`, true)
	caller := indexedFlowClass(t, p, "com/google/android/gms/ads/Caller", `.method public static update()V
    .locals 3
    invoke-virtual {v2, v1}, Landroid/location/LocationManager;->getLastKnownLocation(Ljava/lang/String;)Landroid/location/Location;
    move-result-object v0
    invoke-static {v0}, Ljava/lang/String;->valueOf(Ljava/lang/Object;)Ljava/lang/String;
    move-result-object v0
    invoke-static {v0}, Landroidx/core/Writer;->save(Ljava/lang/String;)V
    return-void
.end method
`, true)
	indexedFlowClass(t, p, "a/a/Quiet", `.method public static idle()V
    .locals 0
    return-void
.end method
`, false)

	p.runDataFlow(context.Background())
	flows := p.result.DataFlows
	if len(flows) != 1 || flows[0].Location.File != entry.Path {
		t.Fatalf("missing manifest-prioritized path through a known SDK caller and field writer: %+v / %+v", flows, p.result.DataFlowStats)
	}
	var fieldWrite, sdkSource bool
	for _, step := range flows[0].Path {
		fieldWrite = fieldWrite || step.File == writer.Path && step.Type == "field_write"
		sdkSource = sdkSource || step.File == caller.Path && step.Type == "source"
	}
	if !fieldWrite || !sdkSource {
		t.Fatalf("cross-SDK provenance missing in retained trace: %+v", flows[0].Path)
	}
	if stats := p.result.DataFlowStats; stats.MethodsTruncated != 3 || stats.MethodsIndexed != 4 || !stats.LimitReached {
		t.Fatalf("method cap did not describe its real effect: %+v", stats)
	}
}
