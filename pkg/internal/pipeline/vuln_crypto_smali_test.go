// pkg/internal/pipeline/vuln_crypto_smali_test.go
//
// Tests for the AST-based weak-crypto detector (audit P0-2 / B5).
package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

// parseCryptoFixture parses smali content and fills method bodies the same
// way Pipeline.processSmali does, mirroring the production wiring.
func parseCryptoFixture(t *testing.T, content string) *types.SmaliClass {
	t.Helper()
	class, err := parser.NewSmaliParser(content).Parse()
	if err != nil {
		t.Fatalf("smali parse failed: %v", err)
	}
	lines := strings.Split(content, "\n")
	for i := range class.Methods {
		m := &class.Methods[i]
		if m.LineStart > 0 && m.LineEnd <= len(lines) {
			m.Body = lines[m.LineStart-1 : m.LineEnd]
		}
	}
	return class
}

func runCryptoAST(t *testing.T, content string) []types.Match {
	t.Helper()
	d := NewVulnCryptoDetector()
	ctx := createDetectorCtx("smali/com/app/Crypto.smali", []byte(content), types.FileTypeSmali)
	ctx.Class = parseCryptoFixture(t, content)
	analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(content)))
	d.Detect(ctx, analysis)
	return analysis.Matches
}

func cryptoMatches(matches []types.Match) []types.Match {
	out := make([]types.Match, 0, len(matches))
	for _, m := range matches {
		if m.Category == types.CategoryWeakCrypto || m.Category == types.CategoryDigestObservation || m.Category == types.CategoryCryptoObservation {
			out = append(out, m)
		}
	}
	return out
}

func TestCryptoAST_DefaultAESIsECB(t *testing.T) {
	matches := cryptoMatches(runCryptoAST(t, `
.class public Lcom/app/Crypto;
.method public encrypt()V
    .locals 2
    const-string v0, "AES"
    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    move-result-object v1
    return-void
.end method
`))
	if len(matches) == 0 {
		t.Fatal("expected default-AES ECB finding, got none")
	}
	if !matches[0].IsCritical {
		t.Error("expected critical severity for default-ECB AES")
	}
	if matches[0].MethodName != "encrypt" {
		t.Errorf("MethodName = %q, want encrypt", matches[0].MethodName)
	}
	if matches[0].Confidence != "high" {
		t.Errorf("Confidence = %q, want high", matches[0].Confidence)
	}
}

func TestCryptoAST_ExplicitECBAndSafeGCM(t *testing.T) {
	ecb := cryptoMatches(runCryptoAST(t, `
.class public Lcom/app/Crypto;
.method public encrypt()V
    .locals 1
    const-string v0, "AES/ECB/PKCS5Padding"
    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    return-void
.end method
`))
	if len(ecb) == 0 {
		t.Fatal("expected AES/ECB finding")
	}

	gcm := cryptoMatches(runCryptoAST(t, `
.class public Lcom/app/Crypto;
.method public encrypt()V
    .locals 1
    const-string v0, "AES/GCM/NoPadding"
    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    return-void
.end method
`))
	if len(gcm) != 0 {
		t.Errorf("AES/GCM must not be flagged, got %d findings", len(gcm))
	}
}

func TestCryptoAST_PostQuantumCryptoIsInformationalInventory(t *testing.T) {
	tests := []struct {
		name, source, family string
	}{
		{"Bouncy Castle ML-KEM API", `.class public Lcom/app/Kem;
.method public parameters()V
    invoke-static {}, Lorg/bouncycastle/pqc/crypto/mlkem/MLKEMParameters;->ml_kem_768()Lorg/bouncycastle/pqc/crypto/mlkem/MLKEMParameters;
    return-void
.end method`, "ml_kem"},
		{"JCA ML-DSA factory", `.class public Lcom/app/Signature;
.method public create()V
    const-string v0, "ML-DSA-65"
    invoke-static {v0}, Ljava/security/Signature;->getInstance(Ljava/lang/String;)Ljava/security/Signature;
    return-void
.end method`, "ml_dsa"},
		{"Bouncy Castle LMS API", `.class public Lcom/app/StatefulSignature;
.method public create()V
    invoke-static {}, Lorg/bouncycastle/pqc/crypto/lms/LMSKeyPairGenerator;->generateKeyPair()Ljava/security/KeyPair;
    return-void
.end method`, "hss_lms"},
		{"Bouncy Castle HQC API", `.class public Lcom/app/Kem;
.method public create()V
    invoke-static {}, Lorg/bouncycastle/pqc/crypto/hqc/HQCKeyPairGenerator;->generateKeyPair()Ljava/security/KeyPair;
    return-void
.end method`, "hqc"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var found *types.Match
			for _, match := range cryptoMatches(runCryptoAST(t, tc.source)) {
				if strings.HasPrefix(match.Metadata["rule_id"], "android.crypto.post_quantum.") {
					found = &match
					break
				}
			}
			if found == nil {
				t.Fatal("expected a post-quantum API inventory finding")
			}
			if found.Metadata["rule_id"] != "android.crypto.post_quantum."+tc.family || found.Category != types.CategoryCryptoObservation ||
				found.Severity != types.SeverityInfo || found.IsCritical || typedFindingFromMatch(*found, "").Kind != "inventory" {
				t.Fatalf("post-quantum API was not kept informational: %+v", *found)
			}
			item := typedFindingFromMatch(*found, "")
			if item.Explanation == nil || item.Explanation.Status != "observation" || len(item.CWE) != 0 {
				t.Fatalf("post-quantum inventory overstated security implications: %+v", item)
			}
		})
	}
}

func TestCryptoAST_PostQuantumProviderHelpersAreNotUseEvidence(t *testing.T) {
	source := `.class public Lcom/app/LibraryGlue;
.method public inspect()V
    invoke-static {}, Lorg/bouncycastle/pqc/crypto/lms/LMSContext;->getParameter()V
    invoke-static {}, Lorg/bouncycastle/pqc/crypto/hqc/HQCEngine;->getParameters()V
    return-void
.end method`
	for _, match := range cryptoMatches(runCryptoAST(t, source)) {
		if strings.HasPrefix(match.Metadata["rule_id"], "android.crypto.post_quantum.") {
			t.Errorf("provider-internal helper call was treated as an application PQC API: %+v", match)
		}
	}
}

func TestCryptoAST_PostQuantumTextAndClassicalCryptoAreNotPQCUse(t *testing.T) {
	controls := []string{
		`.class public Lcom/app/Docs;
.method public note()V
    const-string v0, "ML-KEM and Dilithium are post-quantum algorithms"
    return-void
.end method`,
		`.class public Lcom/app/Signature;
.method public create()V
    const-string v0, "SHA256withECDSA"
    invoke-static {v0}, Ljava/security/Signature;->getInstance(Ljava/lang/String;)Ljava/security/Signature;
    return-void
.end method`,
		`.class public Lcom/app/Verify;
.method public verify()V
    const-string v0, "HSS/LMS"
    invoke-static {v0}, Ljava/lang/String;->valueOf(Ljava/lang/Object;)Ljava/lang/String;
    return-void
.end method`,
	}
	for i, source := range controls {
		for _, match := range cryptoMatches(runCryptoAST(t, source)) {
			if strings.HasPrefix(match.Metadata["rule_id"], "android.crypto.post_quantum.") {
				t.Errorf("control %d was incorrectly classified as PQC API use: %+v", i, match)
			}
		}
	}
}

func TestCryptoAST_ZeroIVPayload(t *testing.T) {
	matches := cryptoMatches(runCryptoAST(t, `
.class public Lcom/app/Crypto;
.method public encrypt()V
    .locals 3
    new-instance v0, Ljavax/crypto/spec/IvParameterSpec;
    const/16 v1, 0x10
    new-array v1, v1, [B
    fill-array-data v1, :array_iv
    invoke-direct {v0, v1}, Ljavax/crypto/spec/IvParameterSpec;-><init>([B)V
    return-void
    :array_iv
    .array-data 1
        0x0t
        0x0t
        0x0t
        0x0t
    .end array-data
.end method
`))
	if len(matches) == 0 {
		t.Fatal("expected static-IV finding")
	}
	if !strings.Contains(matches[0].Context, "all-zero") {
		t.Errorf("expected all-zero IV description, got %q", matches[0].Context)
	}
}

func TestCryptoAST_HardcodedKeyMaterial(t *testing.T) {
	matches := cryptoMatches(runCryptoAST(t, `
.class public Lcom/app/Crypto;
.method public makeKey()Ljavax/crypto/spec/SecretKeySpec;
    .locals 4
    new-instance v0, Ljavax/crypto/spec/SecretKeySpec;
    const-string v1, "supersecretkey16"
    invoke-virtual {v1}, Ljava/lang/String;->getBytes()[B
    move-result-object v2
    const-string v3, "AES"
    invoke-direct {v0, v2, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
    return-object v0
.end method
`))
	if len(matches) == 0 {
		t.Fatal("expected hardcoded-key finding")
	}
	foundKey := false
	for _, m := range matches {
		if strings.Contains(m.Context, "hardcoded key material") {
			foundKey = true
		}
	}
	if !foundKey {
		t.Errorf("expected hardcoded key material finding, got: %v", getMatchSummary(matches))
	}
}

func TestCryptoAST_MD5PurposeRequiresDataFlow(t *testing.T) {
	plain := cryptoMatches(runCryptoAST(t, `
.class public Lcom/app/Crypto;
.method public checksum([B)[B
    .locals 2
    const-string v0, "MD5"
    invoke-static {v0}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
    move-result-object v1
    invoke-virtual {v1, p1}, Ljava/security/MessageDigest;->digest([B)[B
    move-result-object v0
    return-object v0
.end method
`))
	if len(plain) == 0 {
		t.Fatal("expected MD5 finding")
	}
	if plain[0].IsCritical {
		t.Error("plain MD5 checksum use should not be critical")
	}
	if item := typedFindingFromMatch(plain[0], ""); item.Kind != "inventory" || item.Severity != "info" || len(item.CWE) != 0 || item.Explanation == nil || item.Explanation.Status != "needs_review" {
		t.Errorf("generic MD5 use must be inventory pending a security-purpose trace: %#v", item)
	}

	esc := cryptoMatches(runCryptoAST(t, `
.class public Lcom/app/Crypto;
.method public hashPassword(Ljava/lang/String;)[B
    .locals 2
    const-string v0, "MD5"
    invoke-static {v0}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
    move-result-object v1
    invoke-virtual {p1}, Ljava/lang/String;->getBytes()[B
    move-result-object v0
    invoke-virtual {v1, v0}, Ljava/security/MessageDigest;->digest([B)[B
    move-result-object v0
    return-object v0
.end method
`))
	if len(esc) == 0 {
		t.Fatal("expected MD5 finding in password context")
	}
	if esc[0].IsCritical || typedFindingFromMatch(esc[0], "").Kind != "inventory" {
		t.Error("hashPassword naming alone must remain a review observation")
	}
}

func TestCryptoAST_PasswordResetIconChecksumNameIsNotCredentialHashing(t *testing.T) {
	matches := cryptoMatches(runCryptoAST(t, `
.class public Lcom/app/Crypto;
.method public passwordResetIconChecksum([B)[B
    .locals 2
    const-string v0, "MD5"
    invoke-static {v0}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
    move-result-object v1
    invoke-virtual {v1, p1}, Ljava/security/MessageDigest;->digest([B)[B
    move-result-object v0
    return-object v0
.end method
`))
	if len(matches) != 1 || matches[0].IsCritical || typedFindingFromMatch(matches[0], "").Kind != "inventory" {
		t.Fatalf("credential word in method name invented password hashing: %v", matches)
	}
}

func TestCryptoAST_UnrelatedPasswordLiteralDoesNotProveDigestPurpose(t *testing.T) {
	matches := cryptoMatches(runCryptoAST(t, `
.class public Lcom/app/Crypto;
.method public checksum([B)[B
    .locals 3
    const-string v2, "password field is not available"
    const-string v0, "MD5"
    invoke-static {v0}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
    move-result-object v1
    invoke-virtual {v1, p1}, Ljava/security/MessageDigest;->digest([B)[B
    move-result-object v0
    return-object v0
.end method
`))
	if len(matches) != 1 || matches[0].IsCritical || typedFindingFromMatch(matches[0], "").Kind != "inventory" {
		t.Fatalf("unrelated password literal escalated digest use: %v", matches)
	}
}

func TestCryptoFallback_FileWideAuthenticationWordsDoNotProveDigestPurpose(t *testing.T) {
	content := []byte(`MessageDigest.getInstance("MD5"); unrelatedAuthenticationMethod(password)`)
	ctx := createDetectorCtx("src/Checksum.java", content, types.FileTypeText)
	analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(content)))
	NewVulnCryptoDetector().Detect(ctx, analysis)
	if len(analysis.Matches) != 1 {
		t.Fatalf("want one digest observation, got %v", analysis.Matches)
	}
	if item := typedFindingFromMatch(analysis.Matches[0], ""); item.Kind != "inventory" || item.Severity != "info" || len(item.CWE) != 0 {
		t.Fatalf("file-wide authentication text escalated digest without a trace: %#v", item)
	}
}

func TestCryptoAST_ByteFallbackForCompactStreams(t *testing.T) {
	// smali_compact detector streams have no parseable class: ctx.Class stays
	// nil and the legacy byte patterns must still apply.
	d := NewVulnCryptoDetector()
	content := []byte(`cipher.getinstance("aes") and ivparameterspec(new byte[16])`)
	ctx := createDetectorCtx("smali_compact/crypto_smali", content, types.FileTypeSmali)
	analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(content)))
	d.Detect(ctx, analysis)
	if !hasMatchCategory(analysis.Matches, types.CategoryCryptoObservation) {
		t.Errorf("byte fallback produced no findings: %v", getMatchSummary(analysis.Matches))
	}
}

func TestCryptoFallback_AlgorithmReferencesDoNotEstablishVulnerability(t *testing.T) {
	for _, tc := range []struct {
		path    string
		typeID  types.FileType
		content string
	}{
		{"assets/algorithms.json", types.FileTypeJSON, `{"supportedAlgorithms": ["AES/ECB/PKCS5Padding", "RSA/ECB/NoPadding"]}`},
		{"assets/algorithms.properties", types.FileTypeProperties, `example="AES/ECB/PKCS5Padding"`},
		{"assets/crypto-help.txt", types.FileTypeText, `Avoid "AES/ECB/PKCS5Padding" and Cipher.getInstance("AES") in encryption code.`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			ctx := createDetectorCtx(tc.path, []byte(tc.content), tc.typeID)
			analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(tc.content)))
			NewVulnCryptoDetector().Detect(ctx, analysis)
			if len(analysis.Matches) == 0 {
				t.Fatal("crypto references disappeared from inventory")
			}
			result := types.NewAnalysisResult(tc.path)
			result.Files[tc.path] = analysis
			for _, match := range analysis.Matches {
				item := typedFindingFromMatch(match, "")
				if item.Kind != "inventory" || item.Severity != "info" || len(item.CWE) != 0 || match.IsCritical {
					t.Fatalf("unstructured reference became vulnerability: %+v", item)
				}
				result.Findings = append(result.Findings, item)
			}
			if assessment := assessVulnFusion(result); assessment.total != 0 {
				t.Fatalf("references became fusion defect evidence: %+v", assessment)
			}
			if profile := rating.ComputeResultProfile(result); profile.OverallScore != 0 {
				t.Fatalf("references inflated risk: %+v", profile)
			}
		})
	}
}
