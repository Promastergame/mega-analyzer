package apkloader

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDecodeAPKPreservesOuterManifestAndNestedAPK(t *testing.T) {
	root := t.TempDir()
	outerPath := filepath.Join(root, "outer.xapk")
	file, err := os.Create(outerPath)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	entries := map[string][]byte{
		"AndroidManifest.xml": []byte(`<manifest package="com.google.installer"><application/></manifest>`),
		"classes.dex":         []byte("outer dex placeholder"),
		"assets/base.apk":     []byte("nested apk bytes"),
	}
	for name, data := range entries {
		entry, createErr := writer.Create(name)
		if createErr != nil {
			_ = file.Close()
			t.Fatal(createErr)
		}
		if _, writeErr := entry.Write(data); writeErr != nil {
			_ = file.Close()
			t.Fatal(writeErr)
		}
	}
	if err := writer.Close(); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(root, "decoded")
	extractor := NewExtractor()
	extractor.TempDir = root
	decoded, err := extractor.DecodeAPK(context.Background(), outerPath, DecodeOptions{OutputDir: out, NoSmali: true})
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(decoded, "AndroidManifest.xml"))
	if err != nil || !strings.Contains(string(manifest), `package="com.google.installer"`) {
		t.Fatalf("outer manifest was replaced or lost: %s (%v)", manifest, err)
	}
	nested, err := os.ReadFile(filepath.Join(decoded, "assets", "base.apk"))
	if err != nil || string(nested) != "nested apk bytes" {
		t.Fatalf("nested APK was merged/deleted: %q (%v)", nested, err)
	}
	if _, err := os.Stat(filepath.Join(decoded, "apk_merged")); err == nil {
		t.Fatal("decode created an apk_merged output for an outer APK")
	}
}
