package insights

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/testutil"
)

func TestLoadFilesFiltersPathsBeforeReadAndBudgets(t *testing.T) {
	for _, kind := range []string{"dir", "zip", "tar", "tgz"} {
		t.Run(kind, func(t *testing.T) {
			root := testutil.TempDir(t)
			entries := []struct{ name, body string }{{"assets/large.bin", strings.Repeat("x", 128)}, {"classes.dex", "code"}}
			input := root
			switch kind {
			case "dir":
				for _, entry := range entries {
					path := filepath.Join(root, filepath.FromSlash(entry.name))
					if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte(entry.body), 0600); err != nil {
						t.Fatal(err)
					}
				}
			case "zip":
				var buf bytes.Buffer
				w := zip.NewWriter(&buf)
				for _, entry := range entries {
					f, err := w.Create(entry.name)
					if err != nil {
						t.Fatal(err)
					}
					_, _ = f.Write([]byte(entry.body))
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				input = filepath.Join(root, "input.zip")
				if err := os.WriteFile(input, buf.Bytes(), 0600); err != nil {
					t.Fatal(err)
				}
			default:
				var buf bytes.Buffer
				w := tar.NewWriter(&buf)
				for _, entry := range entries {
					if err := w.WriteHeader(&tar.Header{Name: entry.name, Mode: 0600, Size: int64(len(entry.body))}); err != nil {
						t.Fatal(err)
					}
					_, _ = w.Write([]byte(entry.body))
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				data := buf.Bytes()
				input = filepath.Join(root, "input.tar")
				if kind == "tgz" {
					var compressed bytes.Buffer
					g := gzip.NewWriter(&compressed)
					_, _ = g.Write(data)
					if err := g.Close(); err != nil {
						t.Fatal(err)
					}
					data, input = compressed.Bytes(), filepath.Join(root, "input.tgz")
				}
				if err := os.WriteFile(input, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			files, err := LoadFiles(input, LoadOptions{MaxBytesPerFile: 16, MaxTotalBytes: 16, MaxFiles: 1,
				IncludeBinary: true, RequireComplete: true, AcceptPath: acceptsJNIPath})
			if err != nil || len(files) != 1 || files[0].Path != "classes.dex" || string(files[0].Data) != "code" {
				t.Fatalf("irrelevant resources exhausted JNI budget: %+v / %v", files, err)
			}
		})
	}
}

func TestCompleteLoadKeepsEarlierFilesButNeverTruncatedDEX(t *testing.T) {
	root := testutil.TempDir(t)
	for name, body := range map[string]string{"a.smali": "complete", "b.dex": strings.Repeat("d", 32)} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := LoadFiles(root, LoadOptions{MaxBytesPerFile: 16, IncludeBinary: true, RequireComplete: true, AcceptPath: acceptsJNIPath})
	if !errors.Is(err, ErrIncompleteInput) || len(files) != 1 || files[0].Path != "a.smali" {
		t.Fatalf("partial coverage lost or truncated DEX exposed: %+v / %v", files, err)
	}
}

func TestJNIReportsOversizedDEXAsCoverageAndKeepsCompleteMethods(t *testing.T) {
	root := testutil.TempDir(t)
	source := ".class public Lapp/Bridge;\n.super Ljava/lang/Object;\n.method public static native process()V\n.end method\n"
	if err := os.WriteFile(filepath.Join(root, "a.smali"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(filepath.Join(root, "classes.dex"))
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate((32 << 20) + 1); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	report, err := AnalyzeJNI(root)
	if err != nil || report.Status != "incomplete" || len(report.NativeMethods) != 1 {
		t.Fatalf("complete declarations were lost: %+v / %v", report, err)
	}
	coverage := false
	for _, finding := range report.Findings {
		if finding.Title == "JNI DEX analysis incomplete" {
			t.Fatalf("oversized DEX was passed to parser: %+v", finding)
		}
		coverage = coverage || finding.Title == "JNI input coverage incomplete" && strings.Contains(finding.Detail, "size limit")
	}
	if !coverage || !strings.Contains(RenderJNIMarkdown(report), "incomplete") {
		t.Fatalf("missing visible coverage limitation: %+v", report.Findings)
	}
}
