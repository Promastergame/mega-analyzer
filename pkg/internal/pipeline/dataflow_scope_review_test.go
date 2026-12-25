package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/dataflow"
	"mega-analyzer/pkg/internal/types"
)

func TestNestedExportedReceiverDoesNotInheritOuterPrivateFallback(t *testing.T) {
	const source = "recovered_code/nested-dex.dex#code/app/Receiver.smali"
	r := bankingRegressionResult(`<manifest package="app" xmlns:android="http://schemas.android.com/apk/res/android"><application><receiver android:name=".Receiver" android:exported="false"/></application></manifest>`)
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "apk", SHA256: "nested-apk", Metadata: map[string]string{"source_path": "assets/payload.apk"}},
		{Kind: "dex", SHA256: "nested-dex", Metadata: map[string]string{"parent_sha256": "nested-apk"}},
	}}
	r.Files["assets/payload.apk!/AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="app" xmlns:android="http://schemas.android.com/apk/res/android"><application><receiver android:name=".Receiver" android:exported="true"/></application></manifest>`}}
	r.Files[source] = &types.FileAnalysis{Path: source, Hash: "nested-dex", SmaliClass: &types.SmaliClass{Name: "app.Receiver", SuperClass: "android.content.BroadcastReceiver"}}
	p := &Pipeline{result: r}
	manifest := retainedAPKManifest(r)
	privateReceivers := explicitlyPrivateComponents(manifest.Package, manifest.Receivers)
	flow := types.DataFlowFinding{Category: "intent_redirection", Label: uint64(dataflow.LabelIntent), Severity: "high",
		Path: []types.DataFlowStep{{File: source, Method: "Lapp/Receiver;->onReceive(Landroid/content/Context;Landroid/content/Intent;)V", Type: "source"}}}
	all, public := p.manifestComponentSets()
	all, public = componentSetsForDataFlow(r, flow, p.manifestComponentSetsByScope(), all, public)
	if _, exported := public["app.Receiver"]; !exported {
		t.Fatal("nested manifest did not preserve exported receiver")
	}
	if got := privateDataFlowContext(flow, r.Files, nil, privateReceivers, public, all); got != "" {
		t.Fatalf("outer private receiver downgraded nested exported input: %q", got)
	}
}
