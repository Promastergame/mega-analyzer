package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestSavedNestedAPKManifestOwnsSiblingDEXGraphAndServices(t *testing.T) {
	r := types.NewAnalysisResult("")
	const manifest = "recovered_code/payload.apk!/AndroidManifest.xml"
	const listener = "recovered_code/first.dex#code/ced/rfxtl9/au/NotificationMonitorService.smali"
	const helper = "recovered_code/second.dex#code/ced/rfxtl9/au/Relay.smali"
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="outer.stub"><application/></manifest>`}}
	r.Files[manifest] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="different.application.id"><uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28"/><application><service android:name="ced.rfxtl9.au.NotificationMonitorService" android:permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"/></application></manifest>`}}
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "apk", SHA256: "payload", Metadata: map[string]string{"source_path": "assets/base.apk"}},
		{Kind: "dex", SHA256: "first", Metadata: map[string]string{"source_path": "recovered_code/payload.apk!/classes.dex", "parent_sha256": "payload"}},
		{Kind: "dex", SHA256: "second", Metadata: map[string]string{"source_path": "recovered_code/payload.apk!/classes2.dex", "parent_sha256": "payload"}},
	}}
	r.Files[listener] = &types.FileAnalysis{Path: listener, Hash: "first", IsAppCode: true, SmaliClass: parseCryptoFixture(t, `.class public Lced/rfxtl9/au/NotificationMonitorService;
.super Landroid/service/notification/NotificationListenerService;
.method public onNotificationPosted(Landroid/service/notification/StatusBarNotification;)V
    invoke-static {}, Lced/rfxtl9/au/Relay;->send()V
    return-void
.end method`)}
	r.Files[helper] = &types.FileAnalysis{Path: helper, Hash: "second", IsAppCode: true, SmaliClass: parseCryptoFixture(t, `.class public Lced/rfxtl9/au/Relay;
.super Ljava/lang/Object;
.method public static send()V
    return-void
.end method
.method public static unused()V
    return-void
.end method`)}
	owners := recoveredManifestOwners(r)
	for _, hash := range []string{"first", "second"} {
		if owners[hash] != manifest {
			t.Fatalf("%s resolved to unscanned manifest %q", hash, owners[hash])
		}
	}
	r.Findings = []finding.Finding{{Kind: finding.KindInventory, Locations: []finding.Location{{File: listener, Method: "onNotificationPosted"}}},
		{Locations: []finding.Location{{File: helper, Method: "send"}}},
		{Locations: []finding.Location{{File: helper, Method: "unused"}}}}
	r.StaticReachability = buildManifestReachability(r)
	annotateReachability(r)
	if r.StaticReachability.Entries != 1 || r.StaticReachability.Reachable != 2 {
		t.Fatalf("nested lifecycle and sibling DEX call lost: %+v", r.StaticReachability)
	}
	if reach := r.Findings[1].Reachability; reach == nil || reach.Status != "reachable_static" || len(reach.Path) != 2 {
		t.Fatalf("nested sibling method lost its manifest path: %+v", reach)
	}
	if reach := r.Findings[2].Reachability; reach == nil || reach.Status != "no_static_path_found" {
		t.Fatalf("unused sibling method became reachable: %+v", reach)
	}
	newAndroidServiceContext(r).annotate(&r.Findings[0], "Lced/rfxtl9/au/NotificationMonitorService;")
	item := r.Findings[0]
	if item.Explanation == nil || !strings.Contains(strings.Join(item.Explanation.Conditions, "\n"), "Android service declaration in recovered container manifest:") {
		t.Fatalf("nested listener declaration remained unknown: %+v", item)
	}
	if len(item.Evidence) != 1 || item.Evidence[0].Location.File != manifest {
		t.Fatalf("service evidence borrowed an outer manifest: %+v", item.Evidence)
	}
}
