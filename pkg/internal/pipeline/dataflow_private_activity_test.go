package pipeline

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/dataflow"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestLocalAdplayerPrivateActivityIntentRedirection(t *testing.T) {
	const sample = "../../../viruses/9fd5973d8c7d65f6bc65297138ce08905f4c2613319df48ccfca7c7c6d106a40.apk"
	if _, err := os.Stat(sample); os.IsNotExist(err) {
		t.Skip("local adplayer APK fixture unavailable")
	} else if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.OpenReader(sample)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	var manifest, source string
	classes := map[string]string{}
	for _, entry := range archive.File {
		if entry.Name != "AndroidManifest.xml" && !strings.HasSuffix(entry.Name, ".dex") {
			continue
		}
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		if entry.Name == "AndroidManifest.xml" {
			decoded, err := axml.Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			manifest = string(decoded.XMLBytes)
			continue
		}
		parser, err := apkloader.ParseDEXLazy(context.Background(), data)
		if err != nil {
			t.Fatal(err)
		}
		for _, class := range parser.GetClasses() {
			if strings.HasPrefix(class.ClassName, "Lcom/media/systemadsolution/") {
				classes[class.ClassName] = string(apkloader.GenerateSmaliClass(class, parser))
				if class.ClassName == "Lcom/media/systemadsolution/AdPlayerActivity;" {
					source = classes[class.ClassName]
				}
			}
		}
		parser.Close()
	}
	if manifest == "" || source == "" {
		t.Fatal("sample manifest or AdPlayerActivity missing")
	}
	result := bankingRegressionResult(manifest)
	const path = "smali/com/media/systemadsolution/AdPlayerActivity.smali"
	for name, code := range classes {
		classPath := "smali/" + serviceClassDescriptor(name) + ".smali"
		bankingDispatchFixture(t, result, classPath, code)
	}
	graph := dataflow.NewProgram(dataflow.DefaultConfig())
	graph.AddClass(path, result.Files[path].SmaliClass)
	p := &Pipeline{result: result, dataFlow: graph}
	components, exported := p.manifestComponentSets()
	if _, ok := components["com/media/systemadsolution/AdPlayerActivity"]; ok {
		t.Fatal("sample regression requires an undeclared lifecycle base class")
	}
	if _, ok := exported["com.media.systemadsolution.AVOD010AdPlayerActivity"]; ok {
		t.Fatal("sample subclass is exported; private entry refinement does not apply")
	}
	p.runDataFlow(context.Background())
	found := false
	for _, flow := range result.DataFlows {
		if flow.Category != "intent_redirection" {
			continue
		}
		found = true
		item := typedFindingFromDataFlow(flow, nil)
		if flow.InputContext != privateLifecycleEntry || item.Severity != "info" || item.Kind != finding.KindInventory {
			t.Errorf("private activity became an external IPC vulnerability: flow=%+v finding=%+v", flow, item)
		}
	}
	if !found {
		t.Fatal("sample regression must exercise the retained getParcelableExtra -> startActivity path")
	}
}

func TestInheritedActivityExportState(t *testing.T) {
	for _, tc := range []struct {
		name, declarations, want string
	}{
		{"private descendant", `<activity android:name=".Child" android:exported="false"/>`, privateLifecycleEntry},
		{"exported descendant", `<activity android:name=".Child" android:exported="true"/>`, ""},
		{"mixed descendants", `<activity android:name=".Child" android:exported="false"/><activity android:name=".Public" android:exported="true"/>`, ""},
		{"private base with exported descendant", `<activity android:name=".Base" android:exported="false"/><activity android:name=".Child" android:exported="true"/>`, ""},
		{"no declared descendant", `<activity android:name=".Other" android:exported="false"/>`, ""},
		{"exported alias", `<activity android:name=".Child" android:exported="false"/><activity-alias android:name=".Alias" android:targetActivity=".Child" android:exported="true"/>`, ""},
		{"private alias", `<activity android:name=".Child" android:exported="false"/><activity-alias android:name=".Alias" android:targetActivity=".Child" android:exported="false"/>`, privateLifecycleEntry},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bankingRegressionResult(`<manifest package="app" xmlns:android="http://schemas.android.com/apk/res/android"><application>` + tc.declarations + `</application></manifest>`)
			for _, name := range []string{"Child", "Public"} {
				path := "smali/app/" + name + ".smali"
				r.Files[path] = &types.FileAnalysis{Path: path, SmaliClass: &types.SmaliClass{Name: "app." + name, SuperClass: "app.Base"}}
			}
			const path = "smali/app/Base.smali"
			r.Files[path] = &types.FileAnalysis{Path: path, SmaliClass: &types.SmaliClass{Name: "app.Base", SuperClass: "android.app.Activity"}}
			p := &Pipeline{result: r}
			flow := types.DataFlowFinding{Category: "intent_redirection", Label: uint64(dataflow.LabelIntent),
				Path: []types.DataFlowStep{{File: path, Method: "Lapp/Base;->onCreate(Landroid/os/Bundle;)V", Type: "source"}}}
			all, public := p.manifestComponentSets()
			all, public = componentSetsForDataFlow(r, flow, p.manifestComponentSetsByScope(), all, public)
			if got := privateDataFlowContext(flow, r.Files, nil, nil, public, all); got != tc.want {
				t.Fatalf("inherited lifecycle context=%q want=%q", got, tc.want)
			}
		})
	}
}

func TestInheritedActivityExportStateStaysInOwningAPK(t *testing.T) {
	const source = "recovered_code/nested-dex.dex#code/app/Base.smali"
	r := bankingRegressionResult(`<manifest package="app" xmlns:android="http://schemas.android.com/apk/res/android"><application><activity android:name=".Child" android:exported="true"/></application></manifest>`)
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "apk", SHA256: "nested-apk", Metadata: map[string]string{"source_path": "assets/payload.apk"}},
		{Kind: "dex", SHA256: "nested-dex", Metadata: map[string]string{"parent_sha256": "nested-apk"}},
	}}
	r.Files["assets/payload.apk!/AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="app" xmlns:android="http://schemas.android.com/apk/res/android"><application><activity android:name=".Child" android:exported="false"/></application></manifest>`}}
	r.Files["smali/app/Child.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "app.Child", SuperClass: "app.Base"}}
	r.Files[source] = &types.FileAnalysis{Path: source, Hash: "nested-dex", SmaliClass: &types.SmaliClass{Name: "app.Base", SuperClass: "android.app.Activity"}}
	r.Files["recovered_code/nested-dex.dex#code/app/Child.smali"] = &types.FileAnalysis{Hash: "nested-dex", SmaliClass: &types.SmaliClass{Name: "app.Child", SuperClass: "app.Base"}}
	p := &Pipeline{result: r}
	flow := types.DataFlowFinding{Category: "intent_redirection", Label: uint64(dataflow.LabelIntent),
		Path: []types.DataFlowStep{{File: source, Method: "Lapp/Base;->onCreate(Landroid/os/Bundle;)V", Type: "source"}}}
	all, public := p.manifestComponentSets()
	all, public = componentSetsForDataFlow(r, flow, p.manifestComponentSetsByScope(), all, public)
	if got := privateDataFlowContext(flow, r.Files, nil, nil, public, all); got != privateLifecycleEntry {
		t.Fatalf("outer exported descendant contaminated the nested APK: %q", got)
	}
}
