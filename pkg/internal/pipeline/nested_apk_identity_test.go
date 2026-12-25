package pipeline

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/types"
)

func TestNestedAPKIdentityMismatchUsesActualParentAndManifest(t *testing.T) {
	result := types.NewAnalysisResult("outer.apk")
	result.AppPackage = "com.google.installer"
	result.Run = &types.RunMetadata{APKSigning: &types.APKSigningInfo{Unsigned: true}}
	result.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "apk", SHA256: "inner", Metadata: map[string]string{"source_path": "assets/base.apk"}, APKSigning: &types.APKSigningInfo{Certificates: []types.APKCertificate{{SHA256: "signed-inner", Verified: true}}}},
		{Kind: "apk", SHA256: "grandchild", Metadata: map[string]string{"source_path": "assets/base.apk!/assets/next.apk", "parent_sha256": "inner"}},
	}}
	result.Files["assets/base.apk!/AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="dApp.binance.Trading.Signals"/>`}}
	result.Files["assets/base.apk!/assets/next.apk!/AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="dApp.binance.Trading.Signals"/>`}}
	findings := apkSigningFindings(result)
	if len(findings) != 2 {
		t.Fatalf("expected outer unsigned plus one parent identity mismatch: %+v", findings)
	}
	var unsigned, mismatch bool
	for _, item := range findings {
		switch item.RuleID {
		case "android.signing.unsigned_apk":
			unsigned = true
			if len(item.Locations) == 0 || item.Locations[0].File != "AndroidManifest.xml" || item.Severity != "medium" {
				t.Fatalf("unsigned finding wrong owner: %+v", item)
			}
		case "android.container.nested_identity_mismatch":
			mismatch = true
			if !strings.Contains(item.Description, "com.google.installer") || !strings.Contains(item.Description, "dApp.binance.Trading.Signals") || !strings.Contains(item.Description, "assets/base.apk") || len(item.Explanation.Limitations) == 0 {
				t.Fatalf("mismatch lost identity or limits: %+v", item)
			}
		default:
			t.Fatalf("unexpected finding: %+v", item)
		}
	}
	if !unsigned || !mismatch {
		t.Fatalf("missing signing/container findings: %+v", findings)
	}
	result.AppPackage = "dApp.binance.Trading.Signals"
	if got := nestedAPKIdentityFindings(result); len(got) != 0 {
		t.Fatalf("same identity flagged as mismatch: %+v", got)
	}
}

func TestNestedAPKIdentityFullPipelineUsesRecoveredSHAPaths(t *testing.T) {
	makeDEX := func(class, marker string) []byte {
		source := ".class public L" + class + ";\n.super Ljava/lang/Object;\n.method public static run()V\n.registers 1\nconst-string v0, \"" + marker + "\"\nreturn-void\n.end method\n"
		dex, warnings, err := apkloader.AssembleSmaliText("Identity.smali", source, 0)
		if err != nil {
			t.Fatalf("assemble fixture: %v / %v", err, warnings)
		}
		if !validateEmbeddedDEX(dex) {
			t.Fatal("fixture must pass real DEX signature/checksum validation")
		}
		return dex
	}
	makeAPK := func(pkg string, dex []byte, nested []byte) []byte {
		var output bytes.Buffer
		writer := zip.NewWriter(&output)
		entries := map[string][]byte{
			"AndroidManifest.xml": []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="` + pkg + `"><uses-permission android:name="android.permission.INTERNET"/><application android:debuggable="true"/></manifest>`),
			"classes.dex":         dex,
		}
		if nested != nil {
			entries["assets/base.apk"] = nested
		}
		for name, data := range entries {
			entry, err := writer.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := entry.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return output.Bytes()
	}
	// The grandchild shares the nested package. Comparing every descendant to
	// outer would incorrectly produce a second mismatch.
	grandchild := makeAPK("dApp.binance.Trading.Signals", makeDEX("fixture/Grandchild", "grandchild identity"), nil)
	nested := makeAPK("dApp.binance.Trading.Signals", makeDEX("fixture/Nested", "nested identity"), grandchild)
	outer := makeAPK("com.google.installer", makeDEX("fixture/Outer", "outer identity"), nested)
	workspace := t.TempDir()
	input := filepath.Join(workspace, "outer.apk")
	if err := os.WriteFile(input, outer, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	extractor := apkloader.NewExtractor()
	extractor.TempDir = workspace
	root, err := extractor.PrepareInput(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	cfg := leanPipelineConfig(t)
	cfg.OutputDir = t.TempDir()
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Run(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if result.AppPackage != "com.google.installer" {
		t.Fatalf("outer identity overwritten: %s", result.AppPackage)
	}
	sum := sha256.Sum256(nested)
	nestedManifest := "recovered_code/" + hex.EncodeToString(sum[:]) + ".apk!/AndroidManifest.xml"
	if result.Files[nestedManifest] == nil {
		t.Fatalf("fixture did not exercise actual recovered SHA namespace: %s", nestedManifest)
	}
	result.Run = &types.RunMetadata{APKSigning: apkloader.InspectAPKSigning(input)}
	for iteration := 0; iteration < 2; iteration++ {
		RefreshTypedFindings(result)
		count := 0
		for _, item := range result.Findings {
			if item.RuleID != "android.container.nested_identity_mismatch" {
				continue
			}
			count++
			if !strings.Contains(item.Description, "assets/base.apk") || !strings.Contains(item.Description, "com.google.installer") || !strings.Contains(item.Description, "dApp.binance.Trading.Signals") || len(item.Locations) != 1 || item.Locations[0].File != nestedManifest || item.Occurrences != 1 {
				t.Fatalf("mismatch lost recovered manifest/provenance: %+v", item)
			}
		}
		if count != 1 {
			t.Fatalf("refresh %d: expected exactly outer -> nested mismatch, got %d; artifacts=%+v", iteration, count, result.CodeRecovery)
		}
	}
}

func TestRecoveredAPKRecordsItsOwnUnsignedMetadata(t *testing.T) {
	p := &Pipeline{result: types.NewAnalysisResult("root"), config: &config.Config{}}
	artifact := p.recordEmbeddedCodeArtifact(embeddedCodePayload{kind: "apk", data: embeddedTestZIP(t), source: "assets/base.apk"}, "", 1)
	if artifact.APKSigning == nil || !artifact.APKSigning.Unsigned {
		t.Fatalf("recovered APK signing missing: %+v", artifact)
	}
}
