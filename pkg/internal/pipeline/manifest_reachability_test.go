package pipeline

import (
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
	"testing"
)

func TestManifestReachabilitySeparatesSameClassAcrossStages(t *testing.T) {
	r := types.NewAnalysisResult("")
	manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test"><application android:name=".App"/></manifest>`
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: manifest}}
	r.Files["payload!/AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: manifest}}
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{{Kind: "apk", SHA256: "apk", Metadata: map[string]string{"source_path": "payload"}}, {Kind: "dex", SHA256: "dex", Metadata: map[string]string{"parent_sha256": "apk"}}}}
	for _, stage := range []struct {
		path, hash string
		call       bool
	}{{"Outer.smali", "", true}, {"recovered_code/dex.dex#code/App.smali", "dex", false}} {
		m := types.SmaliMethod{Name: "onCreate", ReturnType: "V"}
		if stage.call {
			m.Invokes = []types.Invoke{{Class: "Ltest/App;", Method: "work", ReturnType: "V"}}
		}
		r.Files[stage.path] = &types.FileAnalysis{Hash: stage.hash, SmaliClass: &types.SmaliClass{Name: "Ltest/App;", Methods: []types.SmaliMethod{m, {Name: "work", ReturnType: "V"}, {Name: "template", ReturnType: "V"}}}}
		for _, name := range []string{"work", "template"} {
			r.Findings = append(r.Findings, finding.Finding{RuleID: name, Locations: []finding.Location{{File: stage.path, Method: name}}})
		}
	}
	r.StaticReachability = buildManifestReachability(r)
	annotateReachability(r)
	if r.Findings[0].Reachability.Status != "reachable_static" {
		t.Fatalf("outer path lost: %+v", r.StaticReachability)
	}
	for _, i := range []int{1, 2, 3} {
		if r.Findings[i].Reachability.Status != "no_static_path_found" {
			t.Fatalf("false cross-stage/template path: %+v", r.Findings[i])
		}
	}
	// The recovered manifest must also root its own callbacks, independently
	// of the identically named outer class.
	r.Findings = append(r.Findings, finding.Finding{Locations: []finding.Location{{File: "recovered_code/dex.dex#code/App.smali", Method: "onCreate"}}})
	r.StaticReachability = buildManifestReachability(r)
	annotateReachability(r)
	if r.Findings[4].Reachability.Status != "reachable_static" {
		t.Fatalf("recovered manifest entry lost: %+v", r.StaticReachability)
	}
}

func TestManifestReachabilityResolvesConfirmedNestedComponentClass(t *testing.T) {
	r := types.NewAnalysisResult("")
	manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="androidx.work.impl"><application><receiver android:name=".ForceStopRunnable.BroadcastReceiver"/></application></manifest>`
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: manifest}}
	path := "WorkReceiver.smali"
	method := types.SmaliMethod{Name: "onReceive", Params: "Landroid/content/Context;Landroid/content/Intent;", ReturnType: "V"}
	r.Files[path] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "Landroidx/work/impl/ForceStopRunnable$BroadcastReceiver;", Methods: []types.SmaliMethod{method}}}
	r.StaticReachability = buildManifestReachability(r)
	if r.StaticReachability.Entries != 1 || r.StaticReachability.Reachable != 1 {
		t.Fatalf("manifest inner-class spelling did not root the DEX callback: %+v", r.StaticReachability)
	}
	if got := resolveManifestComponentClass(map[string]bool{"androidx/work/impl/ForceStopRunnable$BroadcastReceiver": true}, "androidx/work/impl/ForceStopRunnable/BroadcastReceiver"); got != "androidx/work/impl/ForceStopRunnable$BroadcastReceiver" {
		t.Fatalf("bad nested class normalization: %s", got)
	}
	if got := resolveManifestComponentClass(map[string]bool{}, "androidx/work/impl/ForceStopRunnable/BroadcastReceiver"); got != "androidx/work/impl/ForceStopRunnable/BroadcastReceiver" {
		t.Fatalf("invented a class without a matching definition: %s", got)
	}
}

func TestReachabilityKeepsQuietBridgeAndSDKLeaves(t *testing.T) {
	r := types.NewAnalysisResult("")
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application android:name=".App"/></manifest>`}}
	r.Files["App.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "app.App", Methods: []types.SmaliMethod{{Name: "onCreate", Invokes: []types.Invoke{{Class: "app.Bridge", Method: "run"}, {Class: "androidx.Lib", Method: "work"}}}}}}
	r.Files["Sink.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "app.Sink", Methods: []types.SmaliMethod{{Name: "send"}, {Name: "sdkOnly"}}}}
	r.Findings = []finding.Finding{{Locations: []finding.Location{{File: "Sink.smali", Method: "send"}}}, {Locations: []finding.Location{{File: "Sink.smali", Method: "sdkOnly"}}}}
	index := map[string]*types.FileAnalysis{
		"Quiet.smali": {SmaliClass: &types.SmaliClass{Name: "app.Bridge", Methods: []types.SmaliMethod{{Name: "run", Invokes: []types.Invoke{{Class: "app.Sink", Method: "send"}}}}}},
		"Lib.smali":   {IsLibrary: true, SmaliClass: &types.SmaliClass{Name: "androidx.Lib", Methods: []types.SmaliMethod{{Name: "work", Invokes: []types.Invoke{{Class: "app.Sink", Method: "sdkOnly"}}}}}},
	}
	r.StaticReachability = buildManifestReachability(r, index)
	annotateReachability(r)
	if r.Findings[0].Reachability.Status != "reachable_static" || r.Findings[1].Reachability.Status != "no_static_path_found" || r.StaticReachability.SDKLeafMethods != 1 {
		t.Fatalf("bridge or leaf handling: %+v", r.StaticReachability)
	}
}

func TestRuleReachabilityUsesActualReachableSinkWithoutInventingDeadHelperEdge(t *testing.T) {
	r := types.NewAnalysisResult("")
	path := "Repo.smali"
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application android:name=".Repo"/></manifest>`}}
	api := types.Invoke{Class: "android.telephony.SmsManager", Method: "sendTextMessage", SourceLocation: types.SourceLocation{Line: 20}}
	r.Files[path] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "app.Repo", Methods: []types.SmaliMethod{
		{Name: "onMessageReceived", Invokes: []types.Invoke{{Class: "app.Repo", Method: "handleInlineOutbox"}}},
		{Name: "handleInlineOutbox", Invokes: []types.Invoke{api}},
		{Name: "unusedHelper", Invokes: []types.Invoke{api}},
	}}}
	loc := finding.Location{File: path, Method: "unusedHelper", Line: 10}
	r.Findings = []finding.Finding{{RuleID: "bank_2fa_sms_forward", Provenance: []finding.Provenance{{}}, Explanation: &finding.Explanation{Status: "heuristic"}, Locations: []finding.Location{loc}, Evidence: []finding.Evidence{finding.NewEvidence("rule_api_call", "Matched api_call: sendTextMessage", "original", loc)}}}
	r.StaticReachability = buildManifestReachability(r)
	annotateReachability(r)
	item := r.Findings[0]
	if item.Reachability.Status != "reachable_static" || item.Explanation.Status != "heuristic" || len(item.Evidence) != 2 {
		t.Fatalf("alternate witness lost or promoted to flow: %+v", item)
	}
	if len(r.StaticReachability.MethodPaths[reachKey(path, &r.Files[path].SmaliClass.Methods[2])]) != 0 {
		t.Fatal("invented reachability for unused helper")
	}
	annotateReachability(r)
	if len(r.Findings[0].Evidence) != 2 {
		t.Fatal("refresh duplicated alternate evidence")
	}
}
