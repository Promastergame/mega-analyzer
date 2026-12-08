package report

import (
	"fmt"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestPlainBriefPrioritizesUniqueHighRulesOverComponents(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	rules := []string{"android.rat.accessibility_control_overlay", "android.rat.accessibility_media_projection", "artifact.high", "archive.fake_encrypted_entry_recovered"}
	for i, rule := range rules {
		for n := 0; n < 3; n++ {
			result.Findings = append(result.Findings, finding.Finding{
				ID: fmt.Sprintf("%s-%d", rule, n), RuleID: rule, Kind: finding.KindMalware, Severity: "high", Title: rule,
				Evidence: []finding.Evidence{finding.NewEvidence("source", "Static proof", rule, finding.Location{File: fmt.Sprintf("payload%d.smali", n), Line: i + 1})},
			})
		}
	}
	for i := 0; i < 4; i++ {
		row := briefBootRow(fmt.Sprintf("app.Component%d", i), false)
		result.Findings = append(result.Findings, finding.Finding{
			ID: row.Class, RuleID: finding.RuleRecoveredComponent, Kind: finding.KindInventory, Severity: "info",
			Evidence: []finding.Evidence{finding.NewEvidence("recovered_component_class", "Definition", row.Class, row.Definition)},
		})
	}
	for _, lang := range []Language{"en", "ru"} {
		opts := DefaultOptions()
		opts.Language = lang
		view := NewViewBuilder(result, opts).Build()
		sources := view.PlainBrief.Sources
		if len(sources) != 5 {
			t.Fatalf("expected five overview sources, got %+v", sources)
		}
		for _, rule := range rules {
			count := 0
			for _, source := range sources[:4] {
				if source.Detail == rule {
					count++
				}
			}
			if count != 1 {
				t.Errorf("high rule %s has %d overview sources: %+v", rule, count, sources)
			}
		}
		if sources[4].Label != lang.pick("Component implementation", "Реализация компонента") {
			t.Errorf("remaining slot did not retain a component: %+v", sources)
		}
		markup := NewHTMLReporter(result).WithMarkdownOptions(opts).WithReportView(&view).BuildHTML()
		start := strings.Index(markup, `class="brief-sources"`)
		if start < 0 {
			t.Fatal("HTML overview sources are missing")
		}
		end := strings.Index(markup[start:], "</details>")
		if end < 0 || strings.Count(markup[start:start+end], "<dt>") != 5 {
			t.Fatal("HTML overview did not retain the curated sources")
		}
	}
}

func TestPlainBriefCriticalRulesKeepPriorityWithoutSource(t *testing.T) {
	item := func(rule, severity, file string) TypedFindingView {
		return TypedFindingView{RuleID: rule, Title: rule, Kind: "malware", Severity: severity,
			EvidenceItems: []finding.Evidence{finding.NewEvidence("source", "", "", finding.Location{File: file})}}
	}
	view := ReportView{TypedFindings: []TypedFindingView{
		item("no.location", "critical", ""),
		item("high.rule", "high", "high.smali"),
		item("critical.rule", "critical", "critical.smali"),
	}}
	brief := buildPlainBrief(view, "en")
	if len(brief.Sources) != 2 || brief.Sources[0].Detail != "critical.rule" || brief.Sources[1].Detail != "high.rule" {
		t.Fatalf("severity ordering or usable sources lost: %+v", brief.Sources)
	}
}
