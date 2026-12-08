package pipeline

import (
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Env-guarded smoke test: AXML_BOMB_DIR=<dir containing a raw compiled
// AndroidManifest.xml> exercises the real archive inspection. Without the
// env var a synthetic APKArchiveInfo drives the finding builder.
func TestAXMLBombFindingBuilder(t *testing.T) {
	res := &types.AnalysisResult{
		TargetDir: os.Getenv("AXML_BOMB_DIR"),
		Run:       &types.RunMetadata{APKArchive: &types.APKArchiveInfo{}},
	}
	// Synthetic archive verdict: two 0x9999 chunks, like the real sample.
	res.Run.APKArchive.AXMLChunkValidated = true
	res.Run.APKArchive.AXMLAnomalies = []types.AXMLChunkAnomaly{
		{Offset: 0x3e604, ChunkType: 0x9999, ChunkBytes: 8},
		{Offset: 0x3e60c, ChunkType: 0x9999, ChunkBytes: 56500008},
	}

	items := axmlChunkBombFindings(res)
	if len(items) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(items))
	}
	if items[0].Severity != "high" || items[0].Kind != finding.KindMalware {
		t.Fatalf("unexpected severity/kind: %s/%s", items[0].Severity, items[0].Kind)
	}
	if !strings.Contains(items[0].Description, "2 non-standard AXML chunk") ||
		!strings.Contains(items[0].Description, "56500008") {
		t.Fatalf("description should list both chunks: %.240s", items[0].Description)
	}
}

// A validated archive with no anomaly must produce nothing.
func TestAXMLBombCleanArchiveProducesNothing(t *testing.T) {
	res := &types.AnalysisResult{
		Run: &types.RunMetadata{APKArchive: &types.APKArchiveInfo{
			AXMLChunkValidated: true,
		}},
	}
	if items := axmlChunkBombFindings(res); len(items) != 0 {
		t.Fatalf("clean archive produced findings: %d", len(items))
	}
}

// Unvalidated archives (postProcess stage, before InspectAPKArchive) skip
// the builder entirely — the finding belongs to the refresh pass.
func TestAXMLBombUnvalidatedArchiveSkips(t *testing.T) {
	res := &types.AnalysisResult{Run: &types.RunMetadata{APKArchive: &types.APKArchiveInfo{}}}
	if items := axmlChunkBombFindings(res); len(items) != 0 {
		t.Fatalf("unvalidated archive produced findings: %d", len(items))
	}
}
