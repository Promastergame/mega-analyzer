package main

import (
	"encoding/json"
	"io"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/pipeline"
	"mega-analyzer/pkg/internal/sbom"
	"mega-analyzer/pkg/internal/types"
)

func TestSBOMSidecarRejectsBinaryMetadataAndRollsUpInventory(t *testing.T) {
	target, output := testutil.TempDir(t), testutil.TempDir(t)
	metadata := filepath.Join(target, "META-INF")
	if err := os.MkdirAll(metadata, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"androidx.core_core.version": "1.9.0\n",
		"kotlinx-coroutines.version": "1.7.3\n",
		"fake.version":               "\x00\x01binary\x08payload",
		"oversized.version":          strings.Repeat("1", 4097),
	} {
		if err := os.WriteFile(filepath.Join(metadata, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	app := NewApp()
	app.opts = &CLIOptions{EnableSBOM: true}
	app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
	result := types.NewAnalysisResult(target)
	app.runMediumModules(result, target, output, "")
	if len(result.ArtifactFindings) != 2 {
		t.Fatalf("expected one inventory summary and one rejection summary, got %d", len(result.ArtifactFindings))
	}
	pipeline.RefreshTypedFindings(result)
	if len(result.Findings) != 2 {
		t.Fatalf("SBOM summary duplicated: %d", len(result.Findings))
	}
	for _, f := range result.Findings {
		if len(f.Title) > 200 || strings.Contains(f.Title, "binary") || strings.Contains(f.Title, "1111111111") {
			t.Fatal("raw metadata leaked into finding title")
		}
	}
	body, err := os.ReadFile(filepath.Join(output, "medium", "sbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rep sbom.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Count != 2 || rep.RejectedMetadata != 2 {
		t.Fatalf("invalid dependency inventory: count=%d rejected=%d", rep.Count, rep.RejectedMetadata)
	}
}
