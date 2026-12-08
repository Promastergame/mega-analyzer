package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestManifestReachabilityRootsRecoveredLooseMultidexInOuterAPK(t *testing.T) {
	r := types.NewAnalysisResult("")
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application><receiver android:name=".Receiver"/></application></manifest>`}}
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "dex", SHA256: "first", Metadata: map[string]string{"source_path": "assets/payload (AES-decrypted)#offset=0xc", "parent_sha256": ""}},
		{Kind: "dex", SHA256: "second", Metadata: map[string]string{"source_path": "assets/payload (AES-decrypted)#offset=0x1000", "parent_sha256": ""}},
	}}
	receiverPath := "recovered_code/first.dex#code/app/Receiver.smali"
	helperPath := "recovered_code/second.dex#code/app/Helper.smali"
	r.Files[receiverPath] = &types.FileAnalysis{Hash: "first", SmaliClass: parseCryptoFixture(t, `.class public Lapp/Receiver;
.super Landroid/content/BroadcastReceiver;
.method public onReceive(Landroid/content/Context;Landroid/content/Intent;)V
    invoke-static {}, Lapp/Helper;->send()V
    return-void
.end method`)}
	r.Files[helperPath] = &types.FileAnalysis{Hash: "second", SmaliClass: parseCryptoFixture(t, `.class public Lapp/Helper;
.super Ljava/lang/Object;
.method public static send()V
    return-void
.end method
.method public static unused()V
    return-void
.end method`)}
	r.Findings = []finding.Finding{
		{Locations: []finding.Location{{File: receiverPath, Method: "onReceive"}}},
		{Locations: []finding.Location{{File: helperPath, Method: "send"}}},
		{Locations: []finding.Location{{File: helperPath, Method: "unused"}}},
	}
	r.StaticReachability = buildManifestReachability(r)
	annotateReachability(r)
	if r.StaticReachability.Entries != 1 || r.StaticReachability.Reachable != 2 {
		t.Fatalf("recovered component and sibling DEX were not joined: %+v", r.StaticReachability)
	}
	for _, index := range []int{0, 1} {
		if r.Findings[index].Reachability == nil || r.Findings[index].Reachability.Status != "reachable_static" {
			t.Fatalf("recovered path %d lost: %+v", index, r.Findings[index])
		}
	}
	if r.Findings[2].Reachability == nil || r.Findings[2].Reachability.Status != "no_static_path_found" {
		t.Fatalf("unused helper incorrectly became reachable: %+v", r.Findings[2])
	}
	if path := r.Findings[1].Reachability.Path; len(path) != 2 || path[0] != receiverPath+"::onReceive(Landroid/content/Context;Landroid/content/Intent;)V" {
		t.Fatalf("missing actual recovered lifecycle path: %+v", path)
	}
}

func TestRecoveredManifestOwnersFollowDEXAncestryAndPreserveAPKBoundary(t *testing.T) {
	r := types.NewAnalysisResult("")
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "dex", SHA256: "root", Metadata: map[string]string{"source_path": "assets/root (offline-recovered)"}},
		{Kind: "dex", SHA256: "root-child", Metadata: map[string]string{"source_path": "inner.dex", "parent_sha256": "root"}},
		{Kind: "apk", SHA256: "apk", Metadata: map[string]string{"source_path": "assets/nested.apk", "parent_sha256": "root"}},
		{Kind: "dex", SHA256: "nested", Metadata: map[string]string{"source_path": "classes.dex", "parent_sha256": "apk"}},
		{Kind: "dex", SHA256: "nested-child", Metadata: map[string]string{"source_path": "child.dex", "parent_sha256": "nested"}},
		{Kind: "dex", SHA256: "unknown-parent", Metadata: map[string]string{"source_path": "assets/unknown", "parent_sha256": "missing"}},
		{Kind: "dex", SHA256: "no-source"},
		{Kind: "dex", SHA256: "untracked-archive", Metadata: map[string]string{"source_path": "assets/other.apk!/classes.dex"}},
		{Kind: "dex", SHA256: "cycle-a", Metadata: map[string]string{"source_path": "a.dex", "parent_sha256": "cycle-b"}},
		{Kind: "dex", SHA256: "cycle-b", Metadata: map[string]string{"source_path": "b.dex", "parent_sha256": "cycle-a"}},
	}}
	owners := recoveredManifestOwners(r)
	for _, hash := range []string{"root", "root-child"} {
		if owners[hash] != "AndroidManifest.xml" || manifestReachabilityScope("recovered_code/"+hash+".dex#code/app/Main.smali", &types.FileAnalysis{Hash: hash}, owners) != "outer" {
			t.Fatalf("outer DEX %s lost its manifest: %+v", hash, owners)
		}
	}
	for _, hash := range []string{"nested", "nested-child"} {
		if owners[hash] != "assets/nested.apk!/AndroidManifest.xml" || manifestReachabilityScope("recovered_code/"+hash+".dex#code/app/Main.smali", &types.FileAnalysis{Hash: hash}, owners) != "assets/nested.apk" {
			t.Fatalf("nested DEX %s crossed the APK boundary: %+v", hash, owners)
		}
	}
	for _, hash := range []string{"unknown-parent", "no-source", "untracked-archive", "cycle-a", "cycle-b"} {
		if owners[hash] != "" {
			t.Fatalf("invented manifest owner for %s: %s", hash, owners[hash])
		}
	}
}
