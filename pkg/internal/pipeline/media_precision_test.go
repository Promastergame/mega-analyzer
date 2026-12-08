package pipeline

import (
	"archive/zip"
	"bytes"
	"context"
	"image"
	"image/png"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestMediaContainerEvidenceDoesNotEstablishMalware(t *testing.T) {
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	entry, err := writer.CreateHeader(&zip.FileHeader{Name: "data.bin", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 8192)
	for i := range data {
		data[i] = byte(i)
	}
	if _, err := entry.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	var picture bytes.Buffer
	if err := png.Encode(&picture, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"archive-under-media-extension.mp4", archive.Bytes()},
		{"renamed-image.mp4", picture.Bytes()},
		{"image-with-appended-archive.png", append(append([]byte(nil), picture.Bytes()...), archive.Bytes()...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipeline, err := NewPipeline(leanPipelineConfig(t))
			if err != nil {
				t.Fatal(err)
			}
			analysis := pipeline.processContent(context.Background(), FileJob{
				Path: tc.name, RelPath: tc.name, Type: types.FileTypeMedia, Size: int64(len(tc.body)),
			}, tc.body)
			if analysis == nil || analysis.MediaData == nil {
				t.Fatal("format indicators disappeared instead of being retained for review")
			}
			if tc.name == "renamed-image.mp4" {
				if !analysis.MediaData.Classification.ExtensionMismatch || analysis.MediaData.Classification.IsPolyglot || analysis.MediaData.RiskScore != 0 || len(analysis.Matches) != 0 {
					t.Fatalf("a renamed image acquired a structural threat finding: %+v", analysis.MediaData)
				}
			} else if len(analysis.Matches) == 0 {
				t.Fatal("independent container evidence disappeared")
			}
			result := types.NewAnalysisResult(tc.name)
			for _, match := range analysis.Matches {
				if match.Category == types.CategoryMalware || match.IsCritical {
					t.Fatalf("container/format evidence escalated to malware: %+v", match)
				}
				item := typedFindingFromMatch(match, "")
				if item.Kind != finding.KindInventory || len(item.CWE) != 0 {
					t.Fatalf("format observation became actionable finding: %+v", item)
				}
				result.Findings = append(result.Findings, item)
			}
			if risk := rating.ComputeResultProfile(result); risk.OverallScore != 0 {
				t.Fatalf("format-only observations raised application risk: %+v", risk)
			}
		})
	}
}

func TestNetworkTriageDoesNotDeclareRequestBenignOrOverwriteOtherEvidence(t *testing.T) {
	for _, tc := range []struct {
		name     string
		category types.Category
	}{
		{"request", types.CategoryNetworkCall},
		{"malware-evidence", types.CategoryMalware},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := makePipelineForTriage()
			pipeline.result.Files["HttpTool.smali"] = &types.FileAnalysis{
				Path: "HttpTool.smali", Type: types.FileTypeSmali,
				Matches: []types.Match{{
					Categorized:       types.Categorized{Category: tc.category},
					Severity:          types.SeverityHigh,
					Text:              "invoke-virtual {v0}, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;",
					Context:           "POST device information",
					ReasonForSeverity: "Independent static behavior evidence",
				}},
			}
			pipeline.triageFindings()
			match := pipeline.result.Files["HttpTool.smali"].Matches[0]
			if bytes.Contains([]byte(match.ReasonForSeverity), []byte("BENIGN")) {
				t.Fatalf("HTTP API name was used as evidence of benign behavior: %+v", match)
			}
			if tc.category == types.CategoryMalware && (match.Severity != types.SeverityHigh || match.ReasonForSeverity != "Independent static behavior evidence") {
				t.Fatalf("generic HTTP triage overwrote independent evidence: %+v", match)
			}
		})
	}
}
