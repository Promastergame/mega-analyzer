package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestPostProcessSubphaseTimings(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		name := "complete"
		if cancelled {
			name = "cancelled"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "plain.txt"), []byte("ordinary neutral sentence"), 0600); err != nil {
				t.Fatal(err)
			}
			p, err := NewPipeline(leanPipelineConfig(t))
			if err != nil {
				t.Fatal(err)
			}
			if cancelled {
				p.result = &types.AnalysisResult{Files: map[string]*types.FileAnalysis{}}
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				p.postProcess(ctx)
			} else if _, err := p.Run(context.Background(), root); err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			var phases []string
			for _, timing := range p.GetStageTimings() {
				if !strings.HasPrefix(timing.Name, "post_processing/") {
					continue
				}
				if seen[timing.Name] || timing.Duration < 0 {
					t.Fatalf("invalid subphase: %+v", timing)
				}
				seen[timing.Name] = true
				phases = append(phases, strings.TrimPrefix(timing.Name, "post_processing/"))
			}
			if len(phases) < 4 || phases[0] != "embedded_code" || phases[1] != "correlations" || phases[len(phases)-2] != "typed findings" || phases[len(phases)-1] != "evidence graph" {
				t.Fatalf("missing phases including deferred finalization: %v", phases)
			}
			if cancelled {
				if !seen["post_processing/cancelled fusion"] {
					t.Fatal("cancelled fusion was not timed")
				}
			} else if len(phases) != 18 {
				t.Fatalf("got %d phases, want 18: %v", len(phases), phases)
			}
		})
	}
}
