package pipeline

import (
	"context"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const firebaseRecoveredManifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="ced.rfxtl9.au">
<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28"/>
<uses-permission android:name="android.permission.INTERNET"/>
<application android:label="AU Bank"><activity android:name=".MainActivity"/>
<receiver android:name=".BootReceiver"><intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter></receiver>
<receiver android:name=".SmsReceiver"/></application></manifest>`

func recoveredFirebaseFixture(t *testing.T) (*types.AnalysisResult, string) {
	t.Helper()
	r := bankingRegressionResult(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="wrapper.app"><application/></manifest>`)
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "apk", SHA256: "payload", Metadata: map[string]string{"source_path": "assets/base.apk"}},
		{Kind: "dex", SHA256: "sms", Metadata: map[string]string{"parent_sha256": "payload", "source_path": "recovered_code/payload.apk!/classes.dex"}},
		{Kind: "dex", SHA256: "repo", Metadata: map[string]string{"parent_sha256": "payload", "source_path": "recovered_code/payload.apk!/classes2.dex"}},
	}}
	manifestPath := "recovered_code/payload.apk!/AndroidManifest.xml"
	r.Files[manifestPath] = &types.FileAnalysis{Path: manifestPath, XMLData: &types.XMLAnalysis{ManifestSource: firebaseRecoveredManifest}}
	smsPath := "recovered_code/sms.dex#code/ced/rfxtl9/au/SmsReceiver.smali"
	bankingRegressionMethod(r, smsPath, "Lced/rfxtl9/au/SmsReceiver;", types.Invoke{Class: "Landroid/telephony/SmsMessage;", Method: "getDisplayMessageBody"})
	r.Files[smsPath].Hash = "sms"
	repoPath := "recovered_code/repo.dex#code/ced/rfxtl9/au/MyService.smali"
	bankingRegressionMethod(r, repoPath, "Lced/rfxtl9/au/MyService;", types.Invoke{Class: "Lcom/google/firebase/database/DatabaseReference;", Method: "setValue"}, types.Invoke{Class: "Lcom/google/firebase/database/Query;", Method: "addValueEventListener"})
	r.Files[repoPath].Hash = "repo"
	p, err := NewPipeline(leanPipelineConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	p.result = r
	p.scanEmbeddedAPKResources(context.Background(), "recovered_code/payload.apk", compileEmbeddedResourceFixture(t), nil)
	return r, "recovered_code/payload.apk!/resources.arsc/res/values/strings.xml"
}

func TestRecoveredFirebaseCorrelationsUseOwnARSCAndSiblingDEX(t *testing.T) {
	r, resourcePath := recoveredFirebaseFixture(t)
	items := bankingFindingsByRule(r)
	for _, rule := range []string{"android.firebase.sensitive_data_channel", "android.firebase.possible_c2"} {
		item := items[rule]
		if item.RuleID == "" || item.Severity != "high" || item.Kind != finding.KindMalware {
			t.Fatalf("nested Firebase capability was not correlated: %s %+v", rule, item)
		}
		if item.Locations[0].File != resourcePath || item.Locations[0].Line <= 0 || !strings.Contains(item.Evidence[0].Snippet, "brothernb-58e73-default-rtdb.firebaseio.com") {
			t.Fatalf("ARSC endpoint provenance was lost: %+v", item)
		}
		for _, location := range item.Locations {
			if location.File == "AndroidManifest.xml" {
				t.Fatalf("wrapper declaration donated to nested Firebase finding: %+v", item)
			}
		}
	}
}

func TestRecoveredFirebaseCorrelationsKeepContainerBoundaries(t *testing.T) {
	for _, scenario := range []string{"outer_endpoint", "other_apk_write", "sdk_write", "launcher"} {
		t.Run(scenario, func(t *testing.T) {
			r, resourcePath := recoveredFirebaseFixture(t)
			repoPath := "recovered_code/repo.dex#code/ced/rfxtl9/au/MyService.smali"
			switch scenario {
			case "outer_endpoint":
				r.Files["res/values/strings.xml"] = r.Files[resourcePath]
				delete(r.Files, resourcePath)
			case "other_apk_write":
				r.CodeRecovery.Artifacts = append(r.CodeRecovery.Artifacts, types.RecoveredArtifact{Kind: "apk", SHA256: "other", Metadata: map[string]string{"source_path": "assets/other.apk"}})
				r.CodeRecovery.Artifacts[2].Metadata["parent_sha256"] = "other"
			case "sdk_write":
				r.Files[repoPath].IsLibrary = true
			case "launcher":
				manifest := r.Files["recovered_code/payload.apk!/AndroidManifest.xml"].XMLData
				manifest.ManifestSource = strings.Replace(manifest.ManifestSource, `<activity android:name=".MainActivity"/>`, `<activity android:name=".MainActivity"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>`, 1)
			}
			items := bankingFindingsByRule(r)
			if _, found := items["android.firebase.possible_c2"]; found {
				t.Fatalf("Firebase C2 inherited unrelated context: %+v", items)
			}
			channel, found := items["android.firebase.sensitive_data_channel"]
			if scenario == "launcher" {
				if !found || channel.Kind != finding.KindInventory || channel.Severity != "info" {
					t.Fatalf("ordinary foreground Firebase capability changed severity: %+v", channel)
				}
			} else if found {
				t.Fatalf("Firebase evidence crossed an APK or SDK boundary: %+v", channel)
			}
		})
	}
}
