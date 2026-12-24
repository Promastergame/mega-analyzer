package fpfilter

import (
	"fmt"
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestNativeFormatInventorySurvivesOrdinaryFilterWithoutRiskScore(t *testing.T) {
	for _, strict := range []bool{false, true} {
		var classified []types.ClassifiedFinding
		for i := 0; i < 8; i++ {
			member := fmt.Sprintf("assets/shield/%d.so", i)
			m := &types.Match{Categorized: types.Categorized{Category: types.CategoryNative}, Severity: types.SeverityInfo,
				Pattern: "Non-ELF content in a .so file", EvidenceType: "native_format", Metadata: map[string]string{"rule_id": "native.so_non_elf", "finding_kind": "inventory"},
				Evidence: []finding.Evidence{finding.NewEvidence("native_format", "Magic", "magic=0001020304050607", finding.Location{File: member})}}
			cf := NewClassifier(nil, nil).Classify(m, member)
			if cf.Verdict != types.VerdictObservation || cf.FinalScore != 0 {
				t.Fatalf("format inventory acquired risk score: %+v", cf)
			}
			classified = append(classified, cf)
		}
		out := NewSuppressionEngine(&config.FPFilterConfig{Enabled: true, MinScore: .55, StrictMode: strict}).Process(classified)
		if !strict && len(out.ClassifiedFindings) != 8 || strict && len(out.ClassifiedFindings) != 0 {
			t.Fatalf("native format evidence lost by score/repetition, or strict mode relaxed: strict=%t; visible=%d", strict, len(out.ClassifiedFindings))
		}
	}
}
