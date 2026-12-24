package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestLegacyPendingIntentExplainsNonApplicableTargetRequirement(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{Path: "AndroidManifest.xml", XMLData: &types.XMLAnalysis{
		ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android"><uses-sdk android:targetSdkVersion="21"/><application/></manifest>`}}
	r.Files["N.smali"] = &types.FileAnalysis{Path: "N.smali", Matches: runPendingIntentAST(t, `.class public Lapp/N;
.method public f()V
    const/4 v3, 0x0
    invoke-static {v0, v1, v2, v3}, Landroid/app/PendingIntent;->getActivity(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;
    return-void
.end method`)}
	p := &Pipeline{result: r}
	p.triageFindings()
	m := r.Files["N.smali"].Matches[0]
	if !strings.Contains(m.Context, "not applicable to declared target API 21") ||
		!strings.Contains(m.Context, "targetSdk is not a runtime ceiling") ||
		strings.Contains(m.Text, "missing FLAG_IMMUTABLE") || m.Metadata["target_sdk"] != "21" {
		t.Fatalf("legacy target was described as a compliance defect or runtime ceiling: %+v", m)
	}
	p.triageFindings()
	if strings.Count(r.Files["N.smali"].Matches[0].Context, "not applicable to declared target API 21") != 1 {
		t.Fatal("repeated finalization duplicates target context")
	}
}

func TestShortNameInventoryRequiresMeasuredAppCluster(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	for path, density := range map[string]float64{"a.smali": .8, "b.smali": .6, "plain.smali": .1, "sdk.smali": 1} {
		r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true, IsLibrary: path == "sdk.smali",
			ObfuscationDensity: density, SmaliClass: &types.SmaliClass{Name: "com.ly." + path}}
	}
	items := shortNameObservations(r)
	if len(items) != 1 || items[0].Severity != "info" || len(items[0].Evidence) != 2 || items[0].Category != string(types.CategoryShortNameObservation) {
		t.Fatalf("measured structure lost or escalated: %+v", items)
	}
	delete(r.Files, "b.smali")
	if len(shortNameObservations(r)) != 0 {
		t.Fatal("isolated short class or library naming became an app cluster")
	}
}
