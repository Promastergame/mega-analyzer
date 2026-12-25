package report

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestBankingCapabilitiesIncludeImpersonationAndArchiveEvasion(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	for _, tc := range []struct {
		rule   string
		column int
	}{
		{"android.masquerading.known_package_brand_mismatch", 0},
		{"android.evasion.hidden_launcher_sensitive_background", 4},
		{"archive.manifest_entry_recovered", 4},
		{"android.archive.empty_dex_padding", 4},
		{"android.firebase.sensitive_data_channel", 3},
		{"android.collection.device_sim_profile", 2},
		{"android.collection.biometric_lockout_credential_capture", 2},
		{"android.control.biometric_lockout_gesture_retry", 2},
		{"android.control.wireless_adb_spake2_tls_pairing", 3},
		{"android.evasion.launcher_alias_switching", 4},
		{"android.persistence.native_guardian_shadowhook", 1},
		{"android.persistence.silent_audio_keepalive", 1},
		{"native.native-remote-control", 3},
		{"native.go-frpc", 3},
	} {
		labels := capabilityLabelsForFinding(r, finding.Finding{RuleID: tc.rule})
		if len(labels[tc.column]) == 0 {
			t.Fatalf("%s missing in capability column %d", tc.rule, tc.column)
		}
	}
}

func TestBankingNetworkInventoryKeepsTenantAndOmitsSDKBoilerplate(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	path := "classes55.dex!/smali/com/google/firebase/database/connection/Connection.smali"
	file := &types.FileAnalysis{Path: path, IsLibrary: true, SmaliClass: &types.SmaliClass{}}
	for _, value := range []string{"https://console.firebase.google.com/", "https://firebase.google.com/docs", "https://github.com/firebase/firebase-android-sdk", "https://www.firebase.com/", "http://schemas.android.com/apk/res/android", "http://127.0.0.1/", "https://plus.google.com/", "https://www.googleapis.com/auth/userinfo.email", "https://tenant-fixture.firebaseio.com/"} {
		file.SmaliClass.Fields = append(file.SmaliClass.Fields, types.SmaliField{Value: value})
	}
	r.Files[path] = file
	r.Files["res/values/strings.xml"] = &types.FileAnalysis{Path: "res/values/strings.xml", NetworkReferences: []types.NetworkReference{{URL: "https://mparivahan-fixture.firebaseio.com", Line: 62, Source: "string/firebase_database_url"}}}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(items) != 2 || items[0].Value != "mparivahan-fixture.firebaseio.com" || items[1].Value != "tenant-fixture.firebaseio.com" {
		t.Fatalf("tenant was lost or SDK boilerplate leaked: %+v", items)
	}
	intelligence := buildStaticIntelligence(r, items)
	if len(intelligence.IOCs) != 2 || intelligence.IOCs[0].Source != "res/values/strings.xml:62" {
		t.Fatalf("resource tenant missing from IOC evidence: %+v", intelligence.IOCs)
	}
}

func TestStaticAssetAndHomepageReferencesAreNotControllerIOCs(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.Files["assets/method.html"] = &types.FileAnalysis{Path: "assets/method.html", NetworkReferences: []types.NetworkReference{{URL: "https://img.icons8.com/icon.png"}, {URL: "http://google.com/"}}}
	r.Files["assets/method.html"].Matches = []types.Match{
		{Categorized: types.Categorized{Category: types.CategoryNetworkEndpoint}, Pattern: "https://img.icons8.com/icon.png", Metadata: map[string]string{"host": "img.icons8.com"}},
		{Categorized: types.Categorized{Category: types.CategoryNetworkEndpoint}, Pattern: "http://google.com/", Metadata: map[string]string{"host": "google.com"}},
	}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(items) != 2 || len(buildStaticIntelligence(r, items).IOCs) != 0 {
		t.Fatalf("static/reference URLs became controller IOCs: %+v", items)
	}
	// A real endpoint on the same host still has independent triage value.
	r.Files["smali/app/Net.smali"] = &types.FileAnalysis{Path: "smali/app/Net.smali", IsAppCode: true,
		NetworkReferences: []types.NetworkReference{{URL: "https://img.icons8.com/api/upload"}, {URL: "https://github.com/attacker/release"}}}
	items = NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if got := buildStaticIntelligence(r, items).IOCs; len(got) != 2 {
		t.Fatalf("independent app endpoint was hidden: %+v", got)
	}
}

func TestSDKPublicHostingEndpointsAreNotBlanketFiltered(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	path := "classes55.dex!/smali/com/google/firebase/Config.smali"
	r.Files[path] = &types.FileAnalysis{Path: path, IsLibrary: true, NetworkReferences: []types.NetworkReference{
		{URL: "https://github.com/firebase/firebase-android-sdk"},
		{URL: "https://www.googleapis.com/auth/drive"},
		{URL: "https://github.com/actor/repo/releases/download/v1/payload.apk"},
		{URL: "https://www.googleapis.com/drive/v3/files"},
		{URL: "https://controller.example.org/command.png"},
	}}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if got := buildStaticIntelligence(r, items).IOCs; len(got) != 3 {
		t.Fatalf("hosting/API endpoint or PNG-shaped controller was hidden: %+v", got)
	}
}

func TestSDKDocumentationHostMetadataDoesNotRestoreOmittedURL(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	path := "classes55.dex!/smali/com/google/firebase/Config.smali"
	r.Files[path] = &types.FileAnalysis{Path: path, IsLibrary: true, Matches: []types.Match{{
		Categorized: types.Categorized{Category: types.CategoryNetworkEndpoint}, Pattern: "https://github.com/firebase/firebase-android-sdk", Metadata: map[string]string{"host": "github.com"},
	}}}
	if got := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators(); len(got) != 0 {
		t.Fatalf("metadata host resurrected an omitted documentation URL: %+v", got)
	}
}
