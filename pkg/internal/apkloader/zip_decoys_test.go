package apkloader

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestZIPDecoysExcludedBeforeExtractionAndArtifactParsing(t *testing.T) {
	var data bytes.Buffer
	w := zip.NewWriter(&data)
	for _, name := range []string{
		"//classes.dex", "//classes2.dex", "//resources.arsc", "//resources.arsc/resources.arsc",
		"/AndroidManifest.xml///.xml", "//META-INF/CERT.RSA", "//META-INF/MANIFEST.MF",
		"//assets/index.android.bundle", "//lib/x86_64/libnative.so", "//assets/app.json",
		"AndroidManifest.xml", "classes.dex", "assets/real.txt", "resources.arsc/res/real.bin",
	} {
		entry, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte("canonical or decoy: " + name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "sample.apk")
	if err := os.WriteFile(archive, data.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	e := NewExtractor()
	if err := e.extractZipSafe(context.Background(), archive, dest); err != nil {
		t.Fatal(err)
	}
	var files []string
	if err := filepath.WalkDir(dest, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(dest, p)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(files) != 4 {
		t.Fatalf("decoys were materialized: %v", files)
	}
	for _, name := range []string{"AndroidManifest.xml", "classes.dex", "assets/real.txt", "resources.arsc/res/real.bin"} {
		content, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(name)))
		if err != nil || string(content) != "canonical or decoy: "+name {
			t.Fatalf("real entry changed: %s: %q (%v)", name, content, err)
		}
	}
	if len(e.Findings) != 1 || !strings.Contains(e.Findings[0].Reason, "[ZIP_SHADOWED_CRITICAL_ENTRIES]") || !strings.Contains(e.Findings[0].Reason, "Excluded 10") {
		t.Fatalf("missing bounded anti-analysis evidence: %+v", e.Findings)
	}
}
