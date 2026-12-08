package sastrules

import (
	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/scanbus"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const dexSASTFixture = `.class public Lapp/Probe;
.super Ljava/lang/Object;
.method public static run()V
.locals 0
invoke-static {}, Levil/Payload;->load()V
return-void
.end method
`

func dexSASTEngine() *Engine {
	return NewEngineFromRuleSets([]RuleSet{{Name: "test", Rules: []Rule{{ID: "payload", Title: "payload", Severity: "high", PatternType: PatRegex, Pattern: `Levil/Payload;->load\(\)V`}}}})
}
func TestDEXSourceSASTWithoutManifest(t *testing.T) {
	data, _, err := apkloader.AssembleSmaliText("Probe.smali", dexSASTFixture, 0)
	if err != nil {
		t.Fatal(err)
	}
	files := make(chan scanbus.File, 1)
	files <- scanbus.File{Path: "classes.dex", Data: data}
	close(files)
	report, err := dexSASTEngine().ScanFiles("missing-manifest.apk", files)
	if err != nil {
		t.Fatal(err)
	}
	if report.DecodedClasses != 1 || report.FilesScanned != 1 || len(report.Matches) != 1 {
		t.Fatalf("DEX code disappeared: %+v", report)
	}
	match := report.Matches[0]
	if match.Line < 1 || !strings.Contains(match.File, "classes.dex!/smali/app/Probe.smali") || !strings.Contains(match.Snippet, "Levil/Payload;") {
		t.Fatalf("missing source coordinates: %+v", match)
	}
}
func TestDEXSourceSASTDoesNotDuplicateExistingClass(t *testing.T) {
	dir := t.TempDir()
	data, _, err := apkloader.AssembleSmaliText("Probe.smali", dexSASTFixture, 0)
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "smali", "app", "Probe.smali")
	if err := os.MkdirAll(filepath.Dir(source), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte(dexSASTFixture), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "classes.dex"), data, 0600); err != nil {
		t.Fatal(err)
	}
	report, err := dexSASTEngine().Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Matches) != 1 || report.Matches[0].File != "smali/app/Probe.smali" {
		t.Fatalf("duplicate class findings: %+v", report.Matches)
	}
	// An unrelated partial source tree must not hide the DEX class.
	if err := os.Rename(source, filepath.Join(filepath.Dir(source), "Other.smali")); err != nil {
		t.Fatal(err)
	}
	report, err = dexSASTEngine().Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	foundDEX := false
	for _, match := range report.Matches {
		foundDEX = foundDEX || strings.Contains(match.File, "classes.dex!/")
	}
	if !foundDEX {
		t.Fatalf("partial source tree hid DEX: %+v", report)
	}
}

func TestSASTSDKPrimitivesDoNotHideConcreteTLSBypass(t *testing.T) {
	engine := NewEngineFromRuleSets([]RuleSet{{Name: "test", Rules: []Rule{
		{ID: "dex_integrity_verifier_tamper", Severity: "high", PatternType: PatRegex, Pattern: "getCertificateFingerprint"},
		{ID: "android_insecure_ssl", Severity: "high", PatternType: PatRegex, Pattern: "ALLOW_ALL_HOSTNAME_VERIFIER"},
	}}})
	code := []byte(".class public Lorg/bouncycastle/Provider;\nconst-string v0, \"getCertificateFingerprint\"\nconst-string v1, \"ALLOW_ALL_HOSTNAME_VERIFIER\"")
	matches := engine.scanFile("classes5.dex!/smali/org/bouncycastle/Provider.smali", code)
	if len(matches) != 1 || matches[0].RuleID != "android_insecure_ssl" {
		t.Fatalf("SDK evidence mixed with real bypass: %+v", matches)
	}
}
