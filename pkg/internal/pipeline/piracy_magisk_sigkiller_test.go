package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func hasPiracySiteMatch(analysis *types.FileAnalysis, site string) bool {
	for _, m := range analysis.Matches {
		if strings.EqualFold(m.Metadata[piracyMetaSiteName], site) {
			return true
		}
	}
	return false
}

// "magisk" inside root-detection code (Superuser.apk / su probes in the
// same file) is the root check itself, not distribution evidence.
func TestMagiskInRootCheckContextNotPiracySite(t *testing.T) {
	detector := NewPiracyDetectorAdapter(loadPiracyDetector())
	rootCheck := ".method public isRooted()Z\n" +
		"    const-string v0, \"/system/app/Superuser.apk\"\n" +
		"    const-string v1, \"/system/xbin/su\"\n" +
		"    const-string v2, \"magisk\"\n" +
		"    return-void\n.end method\n"
	analysis := makeAnalysis("smali/v7.smali")
	ctx := makeKwCtx("smali/v7.smali", rootCheck, types.FileTypeSmali)
	ctx.Ctx = t.Context()
	detector.Detect(ctx, analysis)
	if hasPiracySiteMatch(analysis, "magisk") {
		t.Fatalf("magisk in root-check context became piracy site evidence: %+v", analysis.Matches)
	}

	bare := ".method public tier()Ljava/lang/String;\n    const-string v0, \"magisk\"\n    return-void\n.end method\n"
	analysis = makeAnalysis("smali/v8.smali")
	ctx = makeKwCtx("smali/v8.smali", bare, types.FileTypeSmali)
	ctx.Ctx = t.Context()
	detector.Detect(ctx, analysis)
	if !hasPiracySiteMatch(analysis, "magisk") {
		t.Fatalf("bare magisk reference (no root-check context) must remain: %+v", analysis.Matches)
	}
}

// The full ApkSignatureKillerEx URL must survive as evidence instead
// of collapsing to a bare github.com host.
func TestSignatureKillerToolURLPreserved(t *testing.T) {
	const url = "https://github.com/L-JINBIN/ApkSignatureKillerEx"
	code := ".method public static credit()V\n    const-string v0, \"" + url + "\"\n    return-void\n.end method\n"
	ctx := makeKwCtx("smali/com/mrlee/lifeok.smali", code, types.FileTypeSmali)
	indicator, found := signatureKillerToolIndicator(ctx)
	if !found {
		t.Fatal("ApkSignatureKillerEx URL not detected")
	}
	if indicator.Pattern != url {
		t.Fatalf("full URL must be preserved, got pattern %q (desc %q)", indicator.Pattern, indicator.Description)
	}
	if indicator.Source != "signature_killer_tool" || !strings.Contains(strings.Join(indicator.RiskTags, ","), "signature_tampering") {
		t.Fatalf("tool indicator classification wrong: %+v", indicator)
	}

	plain := ".method public a()V\n    const-string v0, \"https://example.com/some/library\"\n    return-void\n.end method\n"
	ctx = makeKwCtx("smali/com/example/Plain.smali", plain, types.FileTypeSmali)
	if _, found := signatureKillerToolIndicator(ctx); found {
		t.Fatal("unrelated URL misclassified as signature killer")
	}
}
