package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestDigestInventoryDoesNotInheritWeakCipherTaxonomy(t *testing.T) {
	matches := runCryptoAST(t, `.class public Lapp/Crypto;
.method public cache([B)[B
    const-string v0, "MD5"
    invoke-static {v0}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
    move-result-object v1
    invoke-virtual {v1, p1}, Ljava/security/MessageDigest;->digest([B)[B
    move-result-object v0
    return-object v0
.end method
.method public cipher()V
    const-string v0, "AES/ECB/PKCS5Padding"
    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    return-void
.end method`)
	if len(matches) != 2 {
		t.Fatalf("digest/cipher evidence was lost: %+v", matches)
	}
	var digest, cipher bool
	for _, match := range matches {
		item := typedFindingFromMatch(match, "")
		if match.MethodName == "cache" {
			digest = match.Category == types.CategoryDigestObservation && match.Category.Group() == types.GroupTechnical &&
				item.Kind == finding.KindInventory && item.Severity == "info" && len(item.CWE) == 0 && item.Title == "Digest algorithm observation"
		}
		if match.MethodName == "cipher" {
			cipher = match.Category == types.CategoryWeakCrypto && match.Category.Group() == types.GroupSecurity &&
				item.Kind == finding.KindVulnerability && item.Severity == "high" && len(item.CWE) != 0
		}
	}
	if !digest || !cipher {
		t.Fatalf("digest observation and supported cipher flaw share the wrong taxonomy: %+v", matches)
	}
}

func TestLegacyTargetPendingIntentRemainsNeutralTechnicalObservation(t *testing.T) {
	matches := runPendingIntentAST(t, `.class public Lapp/Notification;
.method public content()V
    const/4 v3, 0x0
    invoke-static {v0, v1, v2, v3}, Landroid/app/PendingIntent;->getActivity(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;
    return-void
.end method`)
	result := types.NewAnalysisResult("fixture.apk")
	manifest := []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android"><uses-sdk android:targetSdkVersion="21"/><application/></manifest>`)
	manifestCtx := createDetectorCtx("AndroidManifest.xml", manifest, types.FileTypeXML)
	manifestAnalysis := types.NewFileAnalysis(manifestCtx.Path, manifestCtx.FileType, int64(len(manifest)))
	NewManifestInfoDetector().Detect(manifestCtx, manifestAnalysis)
	result.Files["AndroidManifest.xml"] = manifestAnalysis
	result.Files["Notification.smali"] = &types.FileAnalysis{Path: "Notification.smali", Matches: matches}
	(&Pipeline{result: result}).triageFindings()
	if len(result.Files["Notification.smali"].Matches) != 1 {
		t.Fatal("legacy target was used as a runtime ceiling to suppress API evidence")
	}
	match := result.Files["Notification.smali"].Matches[0]
	item := typedFindingFromMatch(match, "")
	if match.Category != types.CategoryPendingIntentReview || match.Category.Group() != types.GroupTechnical ||
		item.Kind != finding.KindInventory || item.Severity != "info" || len(item.CWE) != 0 || item.Title != "PendingIntent API observation" {
		t.Fatalf("legacy-target API observation retained vulnerability taxonomy: %+v", item)
	}
}

func TestLoaderInventoryAndResolvedExternalRiskKeepSeparateSeverities(t *testing.T) {
	matches := runDynLoadAST(t, `.class public Lapp/Loader;
.method public computed(Ljava/lang/String;)V
    invoke-direct {v0, p1, p1, p1, p1}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    return-void
.end method
.method public external()V
    const-string v1, "/sdcard/Download/module.dex"
    invoke-direct {v0, v1, v1, v1, v1}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    return-void
.end method`)
	result := types.NewAnalysisResult("fixture.apk")
	result.Files["Loader.smali"] = &types.FileAnalysis{Path: "Loader.smali", Matches: matches}
	(&Pipeline{result: result}).triageFindings()
	var observed, actionable bool
	for _, match := range result.Files["Loader.smali"].Matches {
		item := typedFindingFromMatch(match, "")
		if match.MethodName == "computed" {
			observed = item.Kind == finding.KindInventory && item.Severity == "info" && !match.IsCritical && len(item.CWE) == 0 &&
				!strings.Contains(match.ReasonForSeverity, "CRITICAL LIMIT") && match.Category.Group() == types.GroupCodeLoading
		}
		if match.MethodName == "external" {
			actionable = item.Kind == finding.KindVulnerability && item.Severity == "high" && len(item.Explanation.Conditions) != 0
		}
	}
	if !observed || !actionable {
		t.Fatalf("loader observation scale suppressed a real external-path condition: %+v", result.Files["Loader.smali"].Matches)
	}
	if types.CategoryDlopenObfuscation.Group() != types.GroupObfuscation {
		t.Fatal("runtime loading taxonomy change erased actual obfuscation category")
	}
}
