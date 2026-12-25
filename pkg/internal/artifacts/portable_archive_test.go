package artifacts

import (
	"archive/zip"
	"bytes"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/imageforensics"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

func TestArchiveContentsPortablePathsAndInformationalCount(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	var imageData bytes.Buffer
	if err := png.Encode(&imageData, image.NewRGBA(image.Rect(0, 0, 3, 2))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "converted.jpg"), imageData.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "damaged.jpg"), imageData.Bytes()[:15], 0o644); err != nil {
		t.Fatal(err)
	}
	var archiveData bytes.Buffer
	writer := zip.NewWriter(&archiveData)
	if _, err := writer.Create(`splits\feature\base.apk`); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "nested.xapk"), archiveData.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	view, err := Build(Options{ExtractedDir: root})
	if err != nil || view == nil || view.Summary.Total != 3 || view.Summary.Flagged != 1 {
		t.Fatalf("expected only the malformed image to be flagged, got %+v (%v)", view, err)
	}
	for _, item := range view.Items {
		switch item.Path {
		case "assets/converted.jpg":
			if item.Forensic.Verdict != imageforensics.VerdictInformational || !item.Forensic.MimeMismatch {
				t.Fatalf("mismatch evidence lost or incorrectly flagged: %+v", item.Forensic)
			}
		case "assets/damaged.jpg":
			if item.Forensic.Verdict != imageforensics.VerdictUnusualStructure {
				t.Fatalf("damaged image was not flagged: %+v", item.Forensic)
			}
		case "assets/nested.xapk":
			if item.Archive == nil || len(item.Archive.Files) != 1 || item.Archive.Files[0].Path != "splits/feature/base.apk" {
				t.Fatalf("archive member path is not portable: %+v (warnings: %v)", item.Archive, item.Warnings)
			}
		default:
			t.Errorf("unexpected artifact path %q", item.Path)
		}
	}

	result := types.NewAnalysisResult(root)
	var exported bytes.Buffer
	if err := report.NewJSONReporter(result).WithArtifacts(view).GenerateStream(&exported); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"path": "splits/feature/base.apk"`, `"mime_mismatch": true`, `"verdict": "informational"`} {
		if !strings.Contains(exported.String(), want) {
			t.Errorf("JSON report missing %s", want)
		}
	}
	html := report.NewHTMLReporter(result).WithArtifacts(view).BuildHTML()
	for _, want := range []string{`title="assets/converted.jpg"`, `art-verdict-informational">informational`, `"path":"splits/feature/base.apk"`} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML report missing %s", want)
		}
	}
}

func TestPortableArchivePathDoesNotCleanSegmentsOrChangeHostAccess(t *testing.T) {
	hostFile := filepath.Join(t.TempDir(), "physical.bin")
	data := []byte("example content")
	if err := os.WriteFile(hostFile, data, 0o644); err != nil {
		t.Fatal(err)
	}
	externalRoot := t.TempDir()
	item := buildItem(0, Candidate{Path: `\assets\\..\folder\logo.bin`, AbsPath: hostFile, Size: int64(len(data)), Type: TypeOther}, &Budget{maxFileBytes: 1}, externalRoot, Options{})
	if item.Path != "/assets//../folder/logo.bin" || item.ExternalPath != "artifacts/art_0001_logo.bin" {
		t.Fatalf("unexpected display path or export filename: %+v", item)
	}
	exported, err := os.ReadFile(filepath.Join(externalRoot, "art_0001_logo.bin"))
	if err != nil || !bytes.Equal(exported, data) {
		t.Fatalf("portable display path interfered with reading the actual host file: %q (%v)", exported, err)
	}
}
