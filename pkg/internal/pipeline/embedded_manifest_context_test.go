package pipeline

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/configs"
	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

func TestEmbeddedManifestResolvesLabelAndRetainsLargeStageContext(t *testing.T) {
	table, err := axml.ParseARSC(compileEmbeddedResourceFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	numeric := ""
	for _, pkg := range table.Packages {
		for _, typ := range pkg.Types {
			for _, entry := range typ.Entries {
				if typ.Name == "string" && entry.Name == "app_name" {
					numeric = fmt.Sprintf("@0x%08x", pkg.ID<<24|typ.ID<<16|entry.ID)
				}
			}
		}
	}
	if numeric == "" {
		t.Fatal("fixture is missing app_name resource")
	}
	for _, label := range []string{numeric, "@string/app_name"} {
		t.Run(label, func(t *testing.T) {
			p, err := NewPipeline(leanPipelineConfig(t))
			if err != nil {
				t.Fatal(err)
			}
			p.result = types.NewAnalysisResult(t.TempDir())
			const source = "recovered_code/stage2.apk"
			manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="ced.rfxtl9.au"><uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28"/><application android:label="` + label + `"><service android:name=".NotificationMonitorService" android:permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"/></application><!--` + strings.Repeat("padding ", 20<<10) + `--></manifest>`
			p.scanEmbeddedManifest(context.Background(), []byte(manifest), source, table)
			file := p.result.Files[source+"!/AndroidManifest.xml"]
			if file == nil || file.XMLData == nil || file.XMLData.ManifestSourceTruncated || len(file.XMLData.ManifestSource) <= 128<<10 {
				t.Fatalf("large stage-2 manifest context lost: %+v", file)
			}
			found := false
			for _, match := range file.Matches {
				if match.Category == types.CategoryManifestInfo && match.Context == "Application label" {
					found = true
					if match.Pattern != "AU Bank" || match.Text != "AU Bank" || match.File != source+"!/AndroidManifest.xml" {
						t.Fatalf("display label not resolved within its stage: %+v", match)
					}
				}
			}
			if !found {
				t.Fatal("application label match absent")
			}
			if min, target, known := androidSDKPolicy([]byte(file.XMLData.ManifestSource)); !known || min != 21 || target != 28 {
				t.Fatalf("owning manifest SDK policy lost: %d/%d known=%v", min, target, known)
			}
			services, known := parseAndroidServiceDeclarations([]byte(file.XMLData.ManifestSource))
			if !known || len(services) != 1 || services[0].class != "ced/rfxtl9/au/NotificationMonitorService" {
				t.Fatalf("owning manifest service declaration lost: %+v", services)
			}
		})
	}
}

func TestFileScopedCombosUseOwningRecoveredManifestSDKAndPermissions(t *testing.T) {
	engine := rules.NewEngine()
	if err := engine.LoadRulesFromBytes("malware_combos.json", configs.MalwareCombos()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, outerSDK, nestedSDK string
		legacy                    bool
	}{
		{"modern_payload_in_old_wrapper", "", `<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28"/>`, false},
		{"old_payload_in_modern_wrapper", `<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28"/>`, `<uses-sdk android:minSdkVersion="16" android:targetSdkVersion="28"/>`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			outer := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="outer">` + tc.outerSDK + `<uses-permission android:name="android.permission.CAMERA"/><application/></manifest>`
			if err := os.WriteFile(filepath.Join(dir, "AndroidManifest.xml"), []byte(outer), 0600); err != nil {
				t.Fatal(err)
			}
			r := types.NewAnalysisResult(dir)
			r.TargetDir = dir
			const source = "recovered_code/stage2.apk"
			const manifestPath = source + "!/AndroidManifest.xml"
			r.Files[manifestPath] = &types.FileAnalysis{Path: manifestPath, XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="nested">` + tc.nestedSDK + `<uses-permission android:name="android.permission.INTERNET"/><application/></manifest>`}}
			r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
				{Kind: "apk", SHA256: "stage2", Metadata: map[string]string{"source_path": source}},
				{Kind: "dex", SHA256: "dex", Metadata: map[string]string{"source_path": source + "!/classes.dex", "parent_sha256": "stage2"}},
			}}
			const codePath = "recovered_code/dex.dex#code/nested/Web.smali"
			r.Files[codePath] = &types.FileAnalysis{Path: codePath, Hash: "dex", IsAppCode: true, SmaliClass: parseCryptoFixture(t, `.class public Lnested/Web;
.super Ljava/lang/Object;
.method public load()V
 invoke-virtual {v0, v1, v2}, Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V
 invoke-virtual {v0, v1}, Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V
 return-void
.end method`)}
			p := &Pipeline{result: r, rulesEngine: engine}
			var legacy *rules.RuleEvaluationResult
			results := p.evaluateFileScopedCombos(buildRuleContext(r).Permissions)
			for i := range results {
				if results[i].RuleID == "webview_legacy_bridge_surface" {
					legacy = &results[i]
				}
			}
			if (legacy != nil) != tc.legacy {
				t.Fatalf("legacy rule used another APK's SDK: legacy=%+v", legacy)
			}
			if legacy != nil {
				for _, evidence := range legacy.Evidence {
					if evidence.Type == "fact" && evidence.Expected == "android.legacy_js_bridge" && evidence.Source.File != manifestPath {
						t.Fatalf("SDK evidence came from another manifest: %+v", evidence)
					}
				}
			}
			contexts, _ := fileScopedManifestContexts(r, buildRuleContext(r).Permissions)
			if contexts[source].Sources["permission"]["android.permission.INTERNET"].File != manifestPath || len(contexts[source].Permissions) != 1 || len(contexts["outer"].Permissions) != 1 || contexts["outer"].Permissions[0] != "android.permission.CAMERA" {
				t.Fatalf("permissions crossed manifest boundaries: outer=%+v nested=%+v", contexts["outer"].Permissions, contexts[source].Permissions)
			}
		})
	}
}
