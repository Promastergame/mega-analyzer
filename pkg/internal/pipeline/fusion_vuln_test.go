package pipeline

import (
	"fmt"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestVulnFusionInventoryDoesNotBecomeDefectEvidence(t *testing.T) {
	digest := runCryptoAST(t, `.class public Lapp/Checksum;
.method public checksum([B)[B
    .locals 2
    const-string v0, "MD5"
    invoke-static {v0}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
    move-result-object v1
    invoke-virtual {v1, p1}, Ljava/security/MessageDigest;->digest([B)[B
    move-result-object v0
    return-object v0
.end method`)
	mutable := runPendingIntentAST(t, `.class public Lapp/Notification;
.method public create()V
    .locals 4
    const/4 v3, 0
    invoke-static {v0, v1, v2, v3}, Landroid/app/PendingIntent;->getActivity(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;
    return-void
.end method`)
	observations := append(digest, mutable...)
	observations = append(observations,
		types.Match{Categorized: types.Categorized{Category: types.CategorySecurity}, Pattern: "integrity protection", Severity: types.SeverityCritical, IsCritical: true},
		types.Match{Categorized: types.Categorized{Category: types.CategoryHardcodedSecret}, Pattern: "public config reference", Severity: types.SeverityCritical, IsCritical: true, Metadata: map[string]string{"finding_kind": "inventory"}},
	)
	result := &types.AnalysisResult{
		AppPackage: "app.observations",
		Files:      map[string]*types.FileAnalysis{},
		MatchesByCategory: map[types.Category]int{
			types.CategoryWeakCrypto: 100, types.CategoryPendingIntentVuln: 100, types.CategoryHardcodedSecret: 100,
		},
	}
	for i := 0; i < 6; i++ {
		path := fmt.Sprintf("smali/app/Observation%d.smali", i)
		result.Files[path] = &types.FileAnalysis{Path: path, Matches: observations}
		result.Hotspots = append(result.Hotspots, types.Hotspot{Path: path, Score: 99})
	}
	// Rule transport and raw category counters must not override the typed
	// interpretation of the same informational/hardening matches.
	result.RuleMatches = append([]types.Match(nil), observations...)
	for i, feature := range projectVulnDetectorsFeatures(result) {
		if feature != 0 {
			t.Fatalf("observation-only feature %s = %v", vulnDetectorsFusionSchema[i], feature)
		}
	}
	report := runVulnDetectorsFusionIntelligence(result)
	if report == nil {
		t.Fatal("fusion report unavailable")
	}
	for _, evidence := range report.Decision.Evidence {
		switch evidence.Factor {
		case "critical_priority_matches", "hardcoded_secret_matches", "multiple_hotspots":
			t.Fatalf("observations became vulnerability evidence: %+v", evidence)
		}
	}
}

func TestVulnFusionRetainsCipherSecretAndDataFlowDefects(t *testing.T) {
	cipher := runCryptoAST(t, `.class public Lapp/Cipher;
.method public encrypt()V
    .locals 1
    const-string v0, "AES/ECB/PKCS5Padding"
    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    return-void
.end method`)
	if len(cipher) != 1 {
		t.Fatalf("cipher fixture produced %v", cipher)
	}
	path := "smali/app/Cipher.smali"
	cipher[0].File = path
	secret := types.Match{SourceLocation: types.SourceLocation{File: path, Line: 20}, Categorized: types.Categorized{Category: types.CategoryHardcodedSecret}, Pattern: "private key PEM", Severity: types.SeverityCritical, IsCritical: true}
	result := &types.AnalysisResult{
		Files:       map[string]*types.FileAnalysis{path: {Path: path, Matches: append(cipher, secret)}},
		RuleMatches: []types.Match{cipher[0]}, // duplicate transport must not inflate counts
		DataFlows: []types.DataFlowFinding{{
			Category: "command_injection", Source: "Landroid/content/Intent;->getStringExtra", Sink: "Ljava/lang/Runtime;->exec", Severity: "high", Confidence: 0.95,
			Location: types.SourceLocation{File: "smali/app/Exec.smali", Line: 40},
		}},
		Hotspots: []types.Hotspot{{Path: path, Score: 90}, {Path: "smali/app/Exec.smali", Score: 80}, {Path: "smali/app/Observation.smali", Score: 99}},
	}
	assessment := assessVulnFusion(result)
	if assessment.total != 3 || assessment.critical != 1 || assessment.high != 2 || assessment.hotspots != 2 {
		t.Fatalf("actual static defects were lost or duplicate/noise counted: %+v", assessment)
	}
	x := projectVulnDetectorsFeatures(result)
	if x[3] == 0 || x[4] == 0 || x[10] != 0.1 || x[11] != 1 {
		t.Fatalf("actual cipher/secret/dataflow evidence missing: %v", x)
	}
}
