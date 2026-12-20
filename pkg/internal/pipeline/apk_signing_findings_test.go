package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestPublicAPKSigningDistinguishesCertificateFromVerifiedSigner(t *testing.T) {
	const platform = "c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8"
	for _, tc := range []struct {
		name, pkg string
		verified  bool
		installer bool
		kind      finding.Kind
		severity  string
	}{
		{"embedded certificate", "com.google.android.example", false, true, finding.KindMalware, "medium"},
		{"verified platform key", "com.android.example", true, true, finding.KindInventory, "info"},
		{"verified Google-like namespace", "com.google.android.example", true, false, finding.KindMalware, "medium"},
		{"verified Google-like namespace with install permission", "com.google.android.example", true, true, finding.KindMalware, "high"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := &types.AnalysisResult{AppPackage: tc.pkg, Run: &types.RunMetadata{
				APKSigning: &types.APKSigningInfo{Certificates: []types.APKCertificate{
					{SHA256: platform}, {SHA256: strings.ToUpper(platform), Verified: tc.verified},
				}},
			}}
			if tc.installer {
				result.Files = map[string]*types.FileAnalysis{"AndroidManifest.xml": {
					Path: "AndroidManifest.xml", Matches: []types.Match{{
						Categorized: types.Categorized{Category: types.CategoryManifestPermission},
						Pattern:     "android.permission.INSTALL_PACKAGES", EvidenceType: "permission_declaration",
					}},
				}}
			}
			RefreshTypedFindings(result)
			RefreshTypedFindings(result)
			var signing []finding.Finding
			for _, item := range result.Findings {
				if strings.HasPrefix(item.RuleID, "android.signing.") {
					signing = append(signing, item)
				}
			}
			if len(signing) != 1 || signing[0].Kind != tc.kind || signing[0].Severity != tc.severity || signing[0].Occurrences != 1 {
				t.Fatalf("unexpected signer findings: %+v", result.Findings)
			}
			if len(signing[0].Locations) == 0 || signing[0].Locations[0].File == "" {
				t.Fatal("expected a location for the signing evidence")
			}
			profile, _ := rating.ResultProfile(result)
			if (profile.Scores.Malware > 0) != (tc.kind == finding.KindMalware) {
				t.Fatalf("unexpected malware score: %+v", profile.Scores)
			}
		})
	}
}

// The exact default Google Play App Signing DN is issued to ordinary Play
// apps, so it must stay neutral inventory unless the same APK also poses
// as a system component. A com_android_* CN never is a developer identity
// and stays HIGH on its own.
func TestStandardPlaySigningDNStaysInfoWithoutSystemMimicry(t *testing.T) {
	const sha = "ababababababababababababababababababababababababababababababab"
	const playDN = "CN=Android,OU=Android,O=Google Inc.,L=Mountain View,ST=California,C=US"
	for _, tc := range []struct {
		name       string
		subject    string
		pkg        string
		sharedUID  bool
		wantRule   string
		wantKind   finding.Kind
		wantSev    string
		wantMalwar bool
	}{
		{"play dn ordinary game package", playDN, "com.example.game", false, "android.signing.play_app_signing_dn", finding.KindInventory, "info", false},
		{"play dn system package", playDN, "com.google.android.fakeupdater", false, "android.signing.brand_dn_masquerading", finding.KindMalware, "high", true},
		{"play dn sharedUserId system", playDN, "com.example.game", true, "android.signing.brand_dn_masquerading", finding.KindMalware, "high", true},
		{"com_android cn dropper", "CN=com_android_nfc,O=Google Inc.,L=Mountain View,C=US", "com.example.game", false, "android.signing.brand_dn_masquerading", finding.KindMalware, "high", true},
		{"nonstandard google dn no context", "CN=EvilApp,O=Google Inc.,L=Mountain View,C=US", "com.example.game", false, "android.signing.brand_dn_masquerading", finding.KindInventory, "info", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := &types.AnalysisResult{AppPackage: tc.pkg, Run: &types.RunMetadata{
				APKSigning: &types.APKSigningInfo{Certificates: []types.APKCertificate{
					{SHA256: sha, Subject: tc.subject, Verified: true},
				}},
			}}
			if tc.sharedUID {
				result.Files = map[string]*types.FileAnalysis{"AndroidManifest.xml": {
					Path:    "AndroidManifest.xml",
					XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.game" android:sharedUserId="android.uid.system">`},
				}}
			}
			RefreshTypedFindings(result)
			var signing []finding.Finding
			for _, item := range result.Findings {
				if strings.HasPrefix(item.RuleID, "android.signing.") {
					signing = append(signing, item)
				}
			}
			if len(signing) != 1 {
				t.Fatalf("expected one signing finding, got %+v", result.Findings)
			}
			got := signing[0]
			if got.RuleID != tc.wantRule || got.Kind != tc.wantKind || got.Severity != tc.wantSev {
				t.Fatalf("got rule=%s kind=%s severity=%s, want %s/%s/%s (title %q)", got.RuleID, got.Kind, got.Severity, tc.wantRule, tc.wantKind, tc.wantSev, got.Title)
			}
			if tc.sharedUID {
				found := false
				for _, ev := range got.Evidence {
					if ev.Snippet == "android.uid.system" {
						found = true
					}
				}
				if !found {
					t.Fatalf("sharedUserId evidence missing: %+v", got.Evidence)
				}
			}
			profile, _ := rating.ResultProfile(result)
			if (profile.Scores.Malware > 0) != tc.wantMalwar {
				t.Fatalf("unexpected malware score %v for %+v", profile.Scores, got)
			}
		})
	}
}
