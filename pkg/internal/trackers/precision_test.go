package trackers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
)

const trackerGeneratedSmali = `.class public final Lcom/bugsnag/android/internal/AbstractAdapterUtils772;
.super Ljava/lang/Object;
.field private static final TAG:Ljava/lang/String; = "AbstractAdapterUtils772"
.field private static final VERSION:I = 86
.method public final dispatch1()I
.registers 1
const/4 v0, 0x1
return v0
.end method
`

const trackerGeneratedCompanionSmali = `.class public final Lcom/bugsnag/android/internal/AbstractAdapterUtils772$Companion;
.super Ljava/lang/Object;
.method private constructor <init>()V
.registers 1
invoke-direct {p0}, Ljava/lang/Object;-><init>()V
return-void
.end method
.method public synthetic constructor <init>(Lkotlin/jvm/internal/DefaultConstructorMarker;)V
.registers 2
invoke-direct {p0}, Lcom/bugsnag/android/internal/AbstractAdapterUtils772$Companion;-><init>()V
return-void
.end method
`

func trackerDEX(t *testing.T, source string) []byte {
	t.Helper()
	data, _, err := apkloader.AssembleSmaliText("Probe.smali", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestTrackerDEXRequiresClassDefinition(t *testing.T) {
	data := trackerDEX(t, `.class public Ltest/Allowlist;
.super Ljava/lang/Object;
.method public static value()Ljava/lang/String;
.registers 1
const-string v0, "com.bugsnag.android"
return-object v0
.end method
`)
	report, err := Scan(writeArchive(t, map[string][]byte{"classes.dex": data}))
	if err != nil || report.Total != 0 || len(report.UnverifiedMatches) != 0 {
		t.Fatalf("package string became a tracker: %+v, %v", report, err)
	}
}

func TestTrackerGeneratedNamespaceRemainsUnverified(t *testing.T) {
	generated := `.class public final Lcom/bugsnag/android/internal/AbstractAdapterUtils772;
.super Ljava/lang/Object;
.field private static final TAG:Ljava/lang/String; = "AbstractAdapterUtils772"
.field private static final VERSION:I = 86
.method public final compute1()I
.registers 1
const/4 v0, 0x1
return v0
.end method
`
	report, err := Scan(writeArchive(t, map[string][]byte{"classes.dex": trackerDEX(t, generated)}))
	if err != nil || report.Total != 0 || report.Score != 0 || report.Verdict != "unverified" || len(report.UnverifiedMatches) != 1 {
		t.Fatalf("generated namespace scored as SDK: %+v, %v", report, err)
	}
	if !strings.Contains(RenderMarkdown(report), "Unverified namespace matches") {
		t.Fatal("unverified evidence missing from Markdown")
	}
	// An independent SDK definition must still count when a decoy is present.
	actual := strings.Replace(generated, "AbstractAdapterUtils772", "Client", -1)
	actual = strings.Replace(actual, "compute1()I", "startSession()I", -1)
	report, err = Scan(writeArchive(t, map[string][]byte{
		"classes.dex": trackerDEX(t, generated), "classes2.dex": trackerDEX(t, actual),
	}))
	if err != nil || report.Total != 1 || len(report.UnverifiedMatches) != 0 {
		t.Fatalf("real SDK suppressed by generated class: %+v, %v", report, err)
	}
}

func TestShadowHookDoesNotIdentifyPangle(t *testing.T) {
	report, err := Scan(writeArchive(t, map[string][]byte{
		"lib/arm64-v8a/libshadowhook.so": []byte("com/bytedance/shadowhook/ShadowHook"),
	}))
	if err != nil || report.Total != 0 {
		t.Fatalf("ShadowHook misidentified as Pangle: %+v, %v", report, err)
	}
	report, err = Scan(writeArchive(t, map[string][]byte{
		"smali/Pangle.smali": []byte("Lcom/bytedance/sdk/openadsdk/TTAdSdk;"),
	}))
	if err != nil || report.Total != 1 {
		t.Fatalf("actual Pangle namespace missed: %+v, %v", report, err)
	}
}

func TestTrackerGeneratedSmaliDirectoryRemainsUnverified(t *testing.T) {
	dir := t.TempDir()
	write := func(name, source string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("Generated.smali", trackerGeneratedSmali)
	write("Companion.smali", trackerGeneratedCompanionSmali)
	write("GeneratedWithHelper.smali", trackerGeneratedSmali+`.method private static synthetic access$helper()Ljava/lang/String;
.registers 1
const-string v0, "helper"
return-object v0
.end method
`)
	report, err := Scan(dir)
	if err != nil || report.Total != 0 || report.Score != 0 || report.Verdict != "unverified" || len(report.UnverifiedMatches) != 1 || len(report.UnverifiedMatches[0].Hits) != 3 {
		t.Fatalf("extracted generated classes scored as an SDK: %+v, %v", report, err)
	}
	// A separate normal class in that namespace still establishes the SDK.
	write("Actual.smali", strings.ReplaceAll(trackerGeneratedSmali, "AbstractAdapterUtils772", "Client"))
	report, err = Scan(dir)
	if err != nil || report.Total != 1 || len(report.UnverifiedMatches) != 0 {
		t.Fatalf("ordinary namespace definition suppressed by generated files: %+v, %v", report, err)
	}
}

func TestTrackerConstructorOnlyGeneratedCompanionIsOrderIndependent(t *testing.T) {
	db := []Tracker{{ID: "probe", Name: "Probe SDK", Patterns: []string{"com/bugsnag/android"}}}
	for _, dex := range []bool{false, true} {
		idx := newMatcherIndex(db)
		if dex {
			idx.scanFile("classes.dex", trackerDEX(t, trackerGeneratedCompanionSmali))
			idx.scanFile("classes2.dex", trackerDEX(t, trackerGeneratedSmali))
		} else {
			idx.scanFile("Companion.smali", []byte(trackerGeneratedCompanionSmali))
			idx.scanFile("Generated.smali", []byte(trackerGeneratedSmali))
		}
		report := &Report{ByCategory: map[Category]int{}}
		idx.finalize(report)
		if report.Total != 0 || len(report.UnverifiedMatches) != 1 {
			t.Fatalf("companion arriving before parent confirmed the namespace (dex=%t): %+v", dex, report)
		}
	}
	// An actual companion with functionality must not match this narrow guard.
	actual := trackerGeneratedCompanionSmali + `.method public startSession()V
.registers 1
return-void
.end method
`
	report, err := Scan(writeArchive(t, map[string][]byte{"Actual.smali": []byte(actual)}))
	if err != nil || report.Total != 1 {
		t.Fatalf("functional companion was suppressed: %+v, %v", report, err)
	}
}
