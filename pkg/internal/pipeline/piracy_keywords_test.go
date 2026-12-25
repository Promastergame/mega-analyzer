// pkg/internal/pipeline/piracy_keywords_test.go
package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

// Shipped piracy keywords must fire on crack-tool packages (modmenu engines,
// injected fake-licensing packages, stream-spoofing) in both smali (slash
// form) and manifest (dot form), and must stay silent on legitimate
// licensing/billing references.
func TestShippedKeywords_CrackToolPackages(t *testing.T) {
	d := NewCustomKeywordDetector()
	fired := func(path, content string, fileType types.FileType) []string {
		t.Helper()
		a := makeAnalysis(path)
		d.Detect(makeKwCtx(path, content, fileType), a)
		var tags []string
		for _, m := range a.Matches {
			tags = append(tags, m.Context)
		}
		return tags
	}
	hasPiracy := func(tags []string) bool {
		for _, tag := range tags {
			if strings.Contains(tag, "[piracy]") {
				return true
			}
		}
		return false
	}

	// ModMenu engine in smali (slash form) and manifest (dot form).
	modSmali := ".class public Luk/lgl/modmenu/FloatingModMenuService;\n" +
		".super Landroid/app/Service;\n" +
		".method public onClick()V\n" +
		"invoke-virtual {v0}, Luk/lgl/modmenu/Preferences;->loadPrefInt()I\n" +
		"return-void\n.end method\n"
	if tags := fired("smali/uk/lgl/modmenu/FloatingModMenuService.smali", modSmali, types.FileTypeSmali); !hasPiracy(tags) {
		t.Errorf("modmenu smali did not fire piracy keywords: %v", tags)
	}
	manifest := "<manifest package=\"uk.lgl.modmenu\">\n<application/>\n</manifest>\n"
	if tags := fired("AndroidManifest.xml", manifest, types.FileTypeText); !hasPiracy(tags) {
		t.Errorf("modmenu manifest did not fire piracy keywords: %v", tags)
	}

	// Injected fake-licensing package from cracked builds.
	fake := ".class public Landroid/system/licensing/base;\n.super Ljava/lang/Object;\n"
	if tags := fired("smali/android/system/licensing/base.smali", fake, types.FileTypeSmali); !hasPiracy(tags) {
		t.Errorf("fake licensing package did not fire piracy keywords: %v", tags)
	}

	// Morphe stream-spoofing package.
	morphe := ".class public Lapp/morphe/extension/shared/spoof/ClientType;\n.super Ljava/lang/Object;\n"
	if tags := fired("smali/app/morphe/extension/shared/spoof/ClientType.smali", morphe, types.FileTypeSmali); !hasPiracy(tags) {
		t.Errorf("morphe spoof package did not fire piracy keywords: %v", tags)
	}

	// Negative controls: legitimate licensing + billing references stay silent.
	legit := ".method public check()V\n" +
		"invoke-virtual {v0}, Lcom/google/android/vending/licensing/LicenseChecker;->checkAccess()V\n" +
		"invoke-static {v0}, Lcom/android/billingclient/api/BillingClient;->isReady()Z\n" +
		"return-void\n.end method\n"
	if tags := fired("smali/com/app/Billing.smali", legit, types.FileTypeSmali); hasPiracy(tags) {
		t.Errorf("legit licensing code fired piracy keywords: %v", tags)
	}
	clean := ".class public Lcom/example/Plain;\n.super Ljava/lang/Object;\n"
	if tags := fired("smali/com/example/Plain.smali", clean, types.FileTypeSmali); hasPiracy(tags) {
		t.Errorf("clean smali fired piracy keywords: %v", tags)
	}
}

func TestPiracySiteIgnoresPackageLookupsButKeepsDistributionURL(t *testing.T) {
	detector := NewPiracyDetectorAdapter(loadPiracyDetector())
	const path = "smali/example/PackageLookup.smali"
	const references = `const-string v0, "com.gbwhatsapp"
const-string/jumbo v1, "com.tencent.mm"`
	for _, tc := range []struct {
		code string
		want bool
	}{
		{references, false},
		{references + "\n" + `const-string v2, "https://gbwhatsapp.net/download"`, true},
	} {
		analysis := makeAnalysis(path)
		ctx := makeKwCtx(path, tc.code, types.FileTypeSmali)
		ctx.Ctx = t.Context()
		detector.Detect(ctx, analysis)
		found := false
		for _, match := range analysis.Matches {
			found = found || match.Category == types.CategoryPiracySite
		}
		if found != tc.want {
			t.Fatalf("expected piracy site=%t, got %+v", tc.want, analysis.Matches)
		}
	}
}

func TestPiracyLocalizedWordsAreExcludedAndMrLeeMarkersRemain(t *testing.T) {
	detector := NewPiracyDetectorAdapter(loadPiracyDetector())
	for _, tc := range []struct{ path, text string }{
		{"res/values-da/strings.xml", `<resources><string name="eraser">Magisk viskelæder</string></resources>`},
		{"res/values-sv/strings.xml", `<resources><string name="eraser">Magisk suddgummi</string></resources>`},
		{"res/values-ru/strings.xml", `<resources><string name="effects">Бесконечные эффекты</string></resources>`},
	} {
		analysis := makeAnalysis(tc.path)
		ctx := makeKwCtx(tc.path, tc.text, types.FileTypeText)
		ctx.Ctx = t.Context()
		detector.Detect(ctx, analysis)
		if len(analysis.Matches) != 0 {
			t.Fatalf("translated UI word became piracy evidence: %s: %+v", tc.path, analysis.Matches)
		}
	}
	for _, tc := range []struct{ path, text string }{
		{"smali/com/mrlee/lifeok.smali", `.class public Lcom/mrlee/lifeok;
.super Landroid/app/Application;
.method public static killPM()V
return-void
.end method`},
		{"smali/com/android/google/lifeok/activity.smali", `const-string v0, "LEEAPK.COM"
const-string v1, "MOD APKS FOR FREE"
const-string v2, "https://t.me/leeapk_official"`},
		{"res/values-sv/strings.xml", `<resources><string name="mod">MOD APKS FOR FREE https://leeapk.com</string></resources>`},
	} {
		analysis := makeAnalysis(tc.path)
		ctx := makeKwCtx(tc.path, tc.text, types.FileTypeText)
		ctx.Ctx = t.Context()
		detector.Detect(ctx, analysis)
		if len(analysis.Matches) == 0 {
			t.Fatalf("explicit MrLee repack evidence was missed: %s", tc.path)
		}
		for _, match := range analysis.Matches {
			if types.GetCategoryInfo(match.Category).Group != types.GroupPiracy {
				t.Fatalf("repack evidence escaped the piracy/tampering category: %+v", match)
			}
		}
	}
}

func TestSignatureKillerHooksBecomePiracyEvidenceWithAllWitnesses(t *testing.T) {
	const path = "smali/com/mrlee/lifeok.smali"
	const code = `.class public Lcom/mrlee/lifeok;
.method public static killPM()V
invoke-static {v0}, Ljava/lang/reflect/Proxy;->newProxyInstance([Ljava/lang/Class;)Ljava/lang/Object;
invoke-virtual {v0}, Landroid/content/pm/PackageInfo$1;->createFromParcel(Landroid/os/Parcel;)Landroid/content/pm/PackageInfo;
return-void
.end method
.method public static killOpen()V
return-void
.end method`
	for _, tc := range []struct {
		text string
		want bool
	}{
		{code, true},
		{strings.Replace(code, "killOpen(", "openFile(", 1), false},
		{strings.Replace(code, "newProxyInstance(", "newInstance(", 1), false},
	} {
		analysis := makeAnalysis(path)
		ctx := makeKwCtx(path, tc.text, types.FileTypeSmali)
		ctx.Ctx = t.Context()
		NewPiracyDetectorAdapter(loadPiracyDetector()).Detect(ctx, analysis)
		found := false
		for _, match := range analysis.Matches {
			if match.Metadata[piracyMetaSource] == "signature_killer_hooks" {
				found = true
				if types.GetCategoryInfo(match.Category).Group != types.GroupPiracy {
					t.Fatalf("signature killer was treated as malware: %+v", match)
				}
			}
		}
		if found != tc.want {
			t.Fatalf("signature killer evidence=%v, want %v: %+v", found, tc.want, analysis.Matches)
		}
	}
}

func TestSignatureKillerCreatorReplacementBecomesPiracyEvidence(t *testing.T) {
	const path = "smali/com/mrlee/lifeok.smali"
	const code = `.class public Lcom/mrlee/lifeok;
.method private static killPM(Ljava/lang/String;Ljava/lang/String;)V
invoke-direct {v1, v4}, Landroid/content/pm/Signature;-><init>([B)V
sget-object v4, Landroid/content/pm/PackageInfo;->CREATOR:Landroid/os/Parcelable$Creator;
invoke-virtual {v3, v4, v2}, Ljava/lang/reflect/Field;->set(Ljava/lang/Object;Ljava/lang/Object;)V
const-string v1, "sPackageInfoCache"
return-void
.end method
.method private static killOpen(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V
return-void
.end method`
	for _, removed := range []string{"", "killPM", "killOpen", "PackageInfo;->CREATOR", "Signature;-><init>", "Field;->set", "sPackageInfoCache"} {
		text := code
		if removed != "" {
			text = strings.ReplaceAll(text, removed, "unrelated")
		}
		ctx := makeKwCtx(path, text, types.FileTypeSmali)
		indicator, found := signatureKillerPiracyIndicator(ctx)
		if found != (removed == "") {
			t.Fatalf("removed %q: creator replacement found=%v, indicator=%+v", removed, found, indicator)
		}
		if found && (indicator.Source != "signature_killer_hooks" || indicator.Type != "crack") {
			t.Fatalf("creator replacement must remain explicit tampering evidence: %+v", indicator)
		}
	}
}
