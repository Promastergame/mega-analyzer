package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestCoverageFindingFreePhysicalFilesAreCompleted(t *testing.T) {
	root := t.TempDir()
	// A forensic .dat is queued despite having no generic file classification.
	// The pre-scan universe must use the same eligibility rule as streamFiles.
	for _, name := range []string{"neutral.txt", "config.properties", "session.dat"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("ordinary neutral content"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := NewPipeline(leanPipelineConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Files) != 0 {
		t.Fatalf("fixture unexpectedly retained findings: %v", result.Files)
	}
	if result.Coverage.NotAnalyzedTotal != 0 || len(result.Coverage.NotAnalyzed) != 0 || result.Coverage.AnalyzedFiles != 3 || result.Coverage.Parsed != 3 || result.Coverage.Queued != 3 || result.Stats.AnalyzedFiles != 3 {
		t.Fatalf("finding-free files falsely became coverage gaps: coverage=%+v stats=%+v", result.Coverage, result.Stats)
	}
}

func TestCoverageOneDEXDoesNotCoverUnprocessedDEX(t *testing.T) {
	root := t.TempDir()
	p, err := NewPipeline(leanPipelineConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	p.result = types.NewAnalysisResult(root)
	first, second := filepath.Join(root, "classes.dex"), filepath.Join(root, "classes2.dex")
	p.workUnits = map[string]int64{first: 1, second: 1}
	p.jobCoverage = map[string]physicalJobCoverage{first: {parsed: true}}
	p.stats.FilesTotal.Store(2)
	// Retaining a class from one DEX must not imply every physical DEX ran.
	p.result.Files["smali/example/One.smali"] = types.NewFileAnalysis("smali/example/One.smali", types.FileTypeDex, 0)
	p.publishCoverage()
	coverage := p.result.Coverage
	if coverage.Parsed != 1 || coverage.AnalyzedFiles != 1 || coverage.NotAnalyzedTotal != 1 || len(coverage.NotAnalyzed) != 1 || coverage.NotAnalyzed[0].Path != "classes2.dex" {
		t.Fatalf("another DEX's class concealed an unprocessed DEX: %+v", coverage)
	}
	if strings.Contains(coverage.NotAnalyzed[0].Reason, "noise") || strings.Contains(coverage.NotAnalyzed[0].Path, root) {
		t.Fatalf("coverage gap has misleading reason or private absolute path: %+v", coverage.NotAnalyzed)
	}
}

func TestCoverageRetainedReadFailureIsStillIncomplete(t *testing.T) {
	root := t.TempDir()
	p, err := NewPipeline(leanPipelineConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	p.result = types.NewAnalysisResult(root)
	path := filepath.Join(root, "missing.txt")
	p.workUnits = map[string]int64{path: 1}
	p.stats.FilesTotal.Store(1)
	results := make(chan *types.FileAnalysis, 1)
	p.processJobSafe(context.Background(), FileJob{Path: path, RelPath: "missing.txt", Type: types.FileTypeText}, results)
	analysis := <-results
	p.collectResult(analysis)
	p.publishCoverage()
	coverage := p.result.Coverage
	if coverage.FilesFailed != 1 || coverage.AnalyzedFiles != 0 || coverage.NotAnalyzedTotal != 1 || len(coverage.NotAnalyzed) != 1 || !strings.Contains(coverage.NotAnalyzed[0].Reason, "read or parsed") {
		t.Fatalf("retained failure was treated as completed coverage: %+v", coverage)
	}
}

func TestCoveragePhysicalDEXWithoutFindingsCompletes(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "classes.dex"), embeddedTestDEX(), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := NewPipeline(leanPipelineConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if result.Coverage.ParseFailed != 0 || result.Coverage.NotAnalyzedTotal != 0 || result.Coverage.Parsed != 1 || result.Coverage.AnalyzedFiles != 1 {
		t.Fatalf("valid DEX without retained class findings lost completion: %+v", result.Coverage)
	}
}
