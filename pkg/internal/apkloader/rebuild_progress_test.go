package apkloader

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/testutil"
)

func TestRebuildSuccessfulXMLAndDEXReuseAreInformational(t *testing.T) {
	t.Setenv("MEGA_STANDALONE", "1")
	source := testutil.TempDir(t)
	manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example.progress"><uses-sdk android:minSdkVersion="21"/><application android:label="Original"/></manifest>`
	binary, err := axml.CompileTextAXML([]byte(manifest), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(source, "smali", "example"), 0755); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"AndroidManifest.xml": []byte(manifest), "AndroidManifest.xml.bin": binary,
		"smali/example/Value.smali": []byte(".class public Lexample/Value;\n.super Ljava/lang/Object;\n.method public static value()I\n.locals 1\nconst/4 v0, 7\nreturn v0\n.end method\n"),
	}
	for path, content := range files {
		if err := os.WriteFile(filepath.Join(source, filepath.FromSlash(path)), content, 0644); err != nil {
			t.Fatal(err)
		}
	}
	output := filepath.Join(testutil.TempDir(t), "app.apk")
	first := NewAPKRebuilder(source)
	if err := first.Rebuild(context.Background(), output); err != nil {
		t.Fatal(err)
	}
	originalDEX, err := os.ReadFile(filepath.Join(source, "classes.dex"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "AndroidManifest.xml"), []byte(strings.Replace(manifest, "Original", "Edited", 1)), 0644); err != nil {
		t.Fatal(err)
	}
	rebuilt := NewAPKRebuilder(source)
	if err := rebuilt.Rebuild(context.Background(), output); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.OpenReader(output)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	foundDEX, foundManifest := false, false
	for _, entry := range archive.File {
		if entry.Name != "classes.dex" && entry.Name != "AndroidManifest.xml" {
			continue
		}
		rc, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		if entry.Name == "classes.dex" {
			foundDEX = true
			if !bytes.Equal(content, originalDEX) {
				t.Fatal("unchanged Smali must retain the original DEX bytes")
			}
		} else {
			foundManifest = true
			if !axml.SameAXMLSemantics(content, []byte(strings.Replace(manifest, "Original", "Edited", 1))) {
				t.Fatal("manifest edits did not reach the binary APK")
			}
		}
	}
	if !foundDEX || !foundManifest {
		t.Fatal("rebuilt APK is missing its DEX or manifest")
	}
	seen := map[string]DiagnosticSeverity{}
	for _, d := range rebuilt.GetDiagnostics() {
		seen[d.Code] = d.Severity
	}
	for _, code := range []string{"APK_XML_UPDATED", "APK_DEX_REUSED"} {
		if seen[code] != DiagInfo {
			t.Fatalf("successful %s must be informational; diagnostics: %+v", code, rebuilt.GetDiagnostics())
		}
	}
	if seen["APK_SIGNED_DEBUG_VERIFIED"] != DiagWarn {
		t.Fatal("the test-key limitation must remain a warning")
	}
	for _, warning := range rebuilt.GetWarnings() {
		if strings.Contains(warning, "APK_XML_UPDATED") || strings.Contains(warning, "APK_DEX_REUSED") {
			t.Fatalf("successful build step leaked into warnings: %s", warning)
		}
	}
}
