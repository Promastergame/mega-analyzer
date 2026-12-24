package report

import (
	"fmt"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
	"strings"
	"testing"
)

func TestKeyFindingsRetainPhantomComponentContext(t *testing.T) {
	r := types.NewAnalysisResult("fixture")
	for i := 0; i < 6; i++ {
		r.Findings = append(r.Findings, finding.Finding{Fingerprint: fmt.Sprint(i), RuleID: fmt.Sprintf("critical.%d", i), Title: "Code finding", Kind: finding.KindMalware, Severity: "critical"})
	}
	r.Findings = append(r.Findings, finding.Finding{Fingerprint: "phantom", RuleID: "android.manifest.phantom_components", Title: "Phantom manifest components", Kind: finding.KindMalware, Severity: "medium", Locations: []finding.Location{{File: "AndroidManifest.xml", Line: 20}}})
	items := NewViewBuilder(r, DefaultOptions()).extractKeyFindings()
	if len(items) != 6 || !strings.Contains(items[5], "MEDIUM: Phantom manifest components") || !strings.Contains(items[5], "AndroidManifest.xml:20") {
		t.Fatalf("lost packaging context: %+v", items)
	}
}
