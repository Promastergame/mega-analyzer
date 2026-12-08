package pipeline

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func installerEvidenceFixture() *types.AnalysisResult {
	return &types.AnalysisResult{AppPackage: "example.updater", Files: map[string]*types.FileAnalysis{
		"AndroidManifest.xml": {Matches: []types.Match{{EvidenceType: "permission_declaration", Pattern: "android.permission.REQUEST_INSTALL_PACKAGES"}}},
	}}
}

func TestAssetStoreLureRequiresBrandAndInstallPermission(t *testing.T) {
	for _, tc := range []struct {
		name, html, pkg  string
		permission, want bool
	}{
		{"branded_installer", `<title>App Updater</title><img alt="Google Play Logo"><script>window.Android.onUpdateClicked()</script>`, "example.updater", true, true},
		{"generic_updater", `<title>App Updater</title><script>window.Android.onUpdateClicked()</script>`, "example.updater", true, false},
		{"brand_only", `<img alt="Google Play Logo">`, "example.updater", true, false},
		{"no_permission", `Google Play <div id="installer-screen">`, "example.updater", false, false},
		{"official_store", `Google Play <div id="installer-screen">`, "com.android.vending", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := installerEvidenceFixture()
			r.AppPackage = tc.pkg
			r.TargetDir = t.TempDir()
			if !tc.permission {
				r.Files["AndroidManifest.xml"].Matches = nil
			}
			if err := os.MkdirAll(filepath.Join(r.TargetDir, "assets"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(r.TargetDir, "assets", "m.html"), []byte(tc.html), 0644); err != nil {
				t.Fatal(err)
			}
			if got := fakePlayLureFinding(r); (len(got) > 0) != tc.want {
				t.Fatalf("lure=%+v want=%v", got, tc.want)
			}
		})
	}
}

func TestReflectiveInstallerRequiresCoLocatedAPIAndOperation(t *testing.T) {
	r := installerEvidenceFixture()
	method := types.SmaliMethod{Name: "install", Invokes: []types.Invoke{
		{Class: "java.lang.reflect.Method", Method: "invoke"}, {Class: "android.app.PendingIntent", Method: "getBroadcast"},
	}}
	// Character-array literals are how this installer hides its API selectors.
	for _, literal := range []string{"android.content.pm.PackageInstaller", "createSession"} {
		method.Body = append(method.Body, ".array-data 2")
		for _, c := range literal {
			method.Body = append(method.Body, fmt.Sprintf("0x%x", c))
		}
		method.Body = append(method.Body, ".end array-data")
	}
	r.Files["Loader.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Methods: []types.SmaliMethod{method}}}
	if path := reflectiveInstallerLocation(r); path != "Loader.smali" {
		t.Fatalf("array-hidden installer missing: %q", path)
	}
	r.Files["Loader.smali"].SmaliClass.Methods[0].Body = nil
	if path := reflectiveInstallerLocation(r); path != "" {
		t.Fatalf("generic reflection became installer: %q", path)
	}
}

func TestVPNMatrixReadsStructuredInvokesAndRejectsForwarding(t *testing.T) {
	r := installerEvidenceFixture()
	r.Files["Vpn.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{SuperClass: "android.net.VpnService", Methods: []types.SmaliMethod{{
		StringConsts: []types.StringConstant{{Value: "0.0.0.0"}, {Value: "10.99.0.1"}},
		Invokes:      []types.Invoke{{Class: "android.net.VpnService$Builder", Method: "addRoute"}},
	}}}}
	r.Files["Install.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Methods: []types.SmaliMethod{{Invokes: []types.Invoke{{Class: "android.content.pm.PackageInstaller", Method: "createSession"}}}}}}
	if items := vpnBlackholeFinding(r); len(items) != 1 || items[0].RuleID != vpnBlackholeRule {
		t.Fatalf("structured VPN missed: %+v", items)
	}
	r.Files["Vpn.smali"].SmaliClass.Methods[0].Body = []string{"Ljava/net/Socket;"}
	for _, item := range vpnBlackholeFinding(r) {
		if item.RuleID == vpnBlackholeRule {
			t.Fatal("forwarding VPN called blackhole")
		}
	}
}

func TestArchiveCriticalPathsAndNestedManifestEvidence(t *testing.T) {
	r := &types.AnalysisResult{Run: &types.RunMetadata{APKArchive: &types.APKArchiveInfo{
		ManifestDescendants: 29, DEXDescendants: 39, LeadingSlashEntries: 54, EncryptedFlagEntries: 160, NestedManifestEntries: 26,
	}}}
	items := apkArchiveObservations(r)
	if len(items) != 1 || items[0].Severity != "high" || !strings.Contains(items[0].Description, "160") || !strings.Contains(items[0].Description, "39") {
		t.Fatalf("missing archive evidence: %+v", items)
	}
}

func TestInstallerFlowContextRetainsUntrustedOrigins(t *testing.T) {
	r := installerEvidenceFixture()
	r.Files["Loader.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{}}
	flow := types.DataFlowFinding{Category: "reflection_invocation", Source: "Landroid/content/SharedPreferences;->getString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", Location: types.SourceLocation{File: "Loader.smali"}}
	if installerDataFlowContext(flow, r, "Loader.smali") != localInstallerFlow {
		t.Fatal("local installer input not refined")
	}
	flow.Source = "Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;"
	if installerDataFlowContext(flow, r, "Loader.smali") != "" {
		t.Fatal("external installer input was hidden")
	}
	if installerDataFlowContext(flow, r, "") != "" {
		t.Fatal("unverified installer was classified")
	}
}

func TestOpaqueBinaryInventoryKeepsMixedEntropyAndSkipsKnownFormats(t *testing.T) {
	root := t.TempDir()
	assets := filepath.Join(root, "assets")
	if err := os.MkdirAll(assets, 0755); err != nil {
		t.Fatal(err)
	}
	data := dexImage()
	copy(data[:8], []byte("no-magic"))
	for i := len(data) - (32 << 10); i < len(data); i++ {
		data[i] %= 160
	}
	for _, name := range []string{"model.bin", "model.onnx", "database.db", "picture.bin", "model.tflite"} {
		body := append([]byte(nil), data...)
		switch name {
		case "database.db":
			copy(body, []byte("SQLite format 3\x00"))
		case "picture.bin":
			copy(body, []byte("\x89PNG"))
		case "model.tflite":
			copy(body[4:], []byte("TFL3"))
		}
		if err := os.WriteFile(filepath.Join(assets, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	_, samples, issues := readEmbeddedAssets(root)
	if len(samples) != 2 || len(issues) != 0 {
		t.Fatalf("opaque inventory=%+v issues=%+v", samples, issues)
	}
	for _, sample := range samples {
		if sample.MinEntropy >= 7.5 {
			t.Fatal("fixture must exercise a lower-entropy archive tail")
		}
	}
}

func TestFrameworkContextRequiresSDKAndSpecificMethodMarkers(t *testing.T) {
	r := installerEvidenceFixture()
	method := types.SmaliMethod{Name: "onPrepareActionMode", Params: "Landroid/view/ActionMode;Landroid/view/Menu;", ReturnType: "Z"}
	for _, value := range []string{"com.android.internal.view.menu.MenuBuilder", "removeItemAt", "android.intent.action.PROCESS_TEXT", "android.intent.extra.PROCESS_TEXT_READONLY"} {
		method.StringConsts = append(method.StringConsts, types.StringConstant{Value: value})
	}
	r.Files["SDK.smali"] = &types.FileAnalysis{IsLibrary: true, SmaliClass: &types.SmaliClass{Methods: []types.SmaliMethod{method}}}
	flow := types.DataFlowFinding{Category: "reflection_invocation", Source: "Landroid/content/Intent;->getAction()Ljava/lang/String;", Location: types.SourceLocation{File: "SDK.smali", Method: "Lsdk/Helper;->onPrepareActionMode(Landroid/view/ActionMode;Landroid/view/Menu;)Z"}}
	if installerDataFlowContext(flow, r, "") != frameworkSDKFlow {
		t.Fatal("known SDK framework context missing")
	}
	r.Files["SDK.smali"].IsLibrary = false
	if installerDataFlowContext(flow, r, "") != "" {
		t.Fatal("app code hidden by SDK markers")
	}
	r.Files["SDK.smali"].IsLibrary = true
	flow.Category = "command_injection"
	if installerDataFlowContext(flow, r, "") != "" {
		t.Fatal("unrelated dangerous sink hidden")
	}
}
