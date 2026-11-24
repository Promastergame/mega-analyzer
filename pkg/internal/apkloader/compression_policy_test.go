package apkloader

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/testutil"
)

func TestReleaseCompressionRespectsAndroidStoragePolicy(t *testing.T) {
	previous := Standalone()
	SetStandalone(true)
	t.Cleanup(func() { SetStandalone(previous) })
	source := testutil.TempDir(t)
	files := map[string]string{
		"AndroidManifest.xml":         `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example.compression"><uses-sdk android:minSdkVersion="23"/><application android:label="Compression" android:extractNativeLibs="false"/></manifest>`,
		"omnisec-meta.json":           `{"doNotCompress":[" .CUSTOM ","DEX"]}`,
		"smali/example/Value.smali":   ".class public Lexample/Value;\n.super Ljava/lang/Object;\n.method public static value()I\n.locals 1\nconst/4 v0, 1\nreturn v0\n.end method\n",
		"res/values/strings.xml":      `<resources><string name="test_name">Compression</string></resources>`,
		"assets/data.txt":             strings.Repeat("compressible release asset. ", 20000),
		"assets/native-data.custom":   "file accessed without decompression",
		"assets/picture.PNG":          "already-compressed media stays stored",
		"assets/banner.9.PNG":         "9-patch storage policy stays intact",
		"assets/audio.mp3":            "media accessed without decompression",
		"lib/arm64-v8a/libexample.so": "native library mapped from the APK",
	}
	for name, data := range files {
		path := filepath.Join(source, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	stored := []string{"resources.arsc", "classes.dex", "assets/native-data.custom", "assets/picture.PNG", "assets/banner.9.PNG", "assets/audio.mp3", "lib/arm64-v8a/libexample.so"}
	sizes := map[int]uint64{}
	for _, level := range []int{0, 1, 9} {
		t.Run(fmt.Sprintf("level_%d", level), func(t *testing.T) {
			r := NewAPKRebuilderWithOptions(BuildOptions{SourceDir: source, CompressionLevel: &level, IncludeAlignment: true, IncludeSignature: true})
			output := filepath.Join(testutil.TempDir(t), "app.apk")
			if err := r.Rebuild(context.Background(), output); err != nil {
				t.Fatal(err)
			}
			archive, err := zip.OpenReader(output)
			if err != nil {
				t.Fatal(err)
			}
			defer archive.Close()
			entries := map[string]*zip.File{}
			for _, entry := range archive.File {
				entries[entry.Name] = entry
				if original, ok := files[entry.Name]; ok && strings.HasPrefix(entry.Name, "assets/") {
					rc, err := entry.Open()
					if err != nil {
						t.Fatal(err)
					}
					payload, err := io.ReadAll(rc)
					rc.Close()
					if err != nil || string(payload) != original {
						t.Fatalf("entry payload changed: %s %v", entry.Name, err)
					}
				}
			}
			for _, name := range stored {
				if entry := entries[name]; entry == nil || entry.Method != zip.Store {
					t.Errorf("%s must use STORE at level %d; entry: %+v", name, level, entry)
				}
			}
			asset := entries["assets/data.txt"]
			if asset == nil {
				t.Fatal("missing ordinary asset")
			}
			want := uint16(zip.Deflate)
			if level == 0 {
				want = zip.Store
			}
			if asset.Method != want {
				t.Errorf("ordinary asset method = %d, want %d", asset.Method, want)
			}
			sizes[level] = asset.CompressedSize64
			for _, diagnostic := range append(r.Diagnostics, VerifyAPKCompression(output, r.meta)...) {
				if diagnostic.Code == "APK_ZIP_BAD_COMPRESSION" || diagnostic.Severity == DiagError {
					t.Errorf("rebuilt APK has invalid compression: %+v", diagnostic)
				}
			}
		})
	}
	if sizes[9] >= sizes[0]/10 || sizes[9] > sizes[1] {
		t.Fatalf("chosen level did not compress eligible assets: %v", sizes)
	}
}

func TestCompressionPolicyStillDetectsStoredResourceDeflation(t *testing.T) {
	path := filepath.Join(testutil.TempDir(t), "bad.apk")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	entry, err := w.CreateHeader(&zip.FileHeader{Name: "resources.arsc", Method: zip.Deflate})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("resource table")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range VerifyAPKCompression(path, nil) {
		if diagnostic.Code == "APK_ZIP_BAD_COMPRESSION" && diagnostic.Path == "resources.arsc" {
			return
		}
	}
	t.Fatal("verifier did not report an incorrectly deflated runtime resource")
}
