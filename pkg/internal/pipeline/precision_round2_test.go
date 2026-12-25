package pipeline

import (
	"encoding/base64"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestRSANoPaddingDoesNotImplySymmetricECBOrUnencodedRSA(t *testing.T) {
	for _, transformation := range []string{"RSA/ECB/NoPadding", "RSA/None/NoPadding", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"} {
		content := `.class public Lcom/app/AdbSigner;
.super Ljava/lang/Object;
.method public sign([B)[B
    .locals 3
    const-string v0, "` + transformation + `"
    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    move-result-object v0
    invoke-virtual {v0, v1}, Ljavax/crypto/Cipher;->update([B)[B
    invoke-virtual {v0, p1}, Ljavax/crypto/Cipher;->doFinal([B)[B
    move-result-object v2
    return-object v2
.end method`
		matches := cryptoMatches(runCryptoAST(t, content))
		for _, m := range matches {
			if m.IsCritical || m.Severity != types.SeverityInfo || m.Category != types.CategoryCryptoObservation ||
				strings.Contains(m.Text, "identical plaintext") || strings.Contains(m.Text, "textbook RSA") {
				t.Fatalf("%s incorrectly became a proven crypto defect: %+v", transformation, m)
			}
		}
		if strings.Contains(transformation, "NoPadding") && len(matches) != 1 {
			t.Fatalf("raw operation missing from inventory: %+v", matches)
		}
	}
}

func TestLegacyPEMDetectorsRequireEmbeddedMaterial(t *testing.T) {
	for _, material := range []bool{false, true} {
		body := ""
		if material {
			body = base64.StdEncoding.EncodeToString(make([]byte, 64))
		}
		content := []byte("-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n-----END RSA PRIVATE KEY-----")
		ctx := createDetectorCtx("smali/com/app/Key.smali", content, types.FileTypeSmali)
		analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(content)))
		NewVulnSecretDetector().Detect(ctx, analysis)
		if (len(analysis.Matches) > 0) != material {
			t.Fatalf("material=%v legacy secrets: %+v", material, analysis.Matches)
		}
		result := ScanContent(content, ctx.Path, ctx.FileType, SourceKindSmali, 0)
		found := false
		for _, f := range result.Findings {
			found = found || f.Pattern == "RSA private key"
		}
		if found != material {
			t.Fatalf("material=%v heuristics: %+v", material, result.Findings)
		}
	}
}

func TestNativeCapabilitySymbolDoesNotEstablishPaidFeatureGate(t *testing.T) {
	analysis := &types.FileAnalysis{Path: "lib/frpc.so", Matches: []types.Match{
		{Categorized: types.Categorized{Category: types.CategoryProFeature}, Pattern: "Has feature check"},
		{Categorized: types.Categorized{Category: types.CategoryMalware}, Pattern: "Remote command handler"},
	}}
	refineNativeCryptoReferences([]byte("Go hasFeature"), analysis)
	if len(analysis.Matches) != 1 || analysis.Matches[0].Pattern != "Remote command handler" {
		t.Fatalf("native refinement: %+v", analysis.Matches)
	}
}
