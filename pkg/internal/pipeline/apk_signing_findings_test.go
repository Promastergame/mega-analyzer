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
