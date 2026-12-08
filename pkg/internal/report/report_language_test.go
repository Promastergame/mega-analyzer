package report

import (
	"fmt"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestMediaFragmentControlsAreScopedToEachReconstruction(t *testing.T) {
	r := types.NewAnalysisResult("fixture")
	r.CodeRecovery = &types.CodeRecoverySummary{Status: "analyzed"}
	for _, dir := range []string{"first", "second"} {
		r.CodeRecovery.Artifacts = append(r.CodeRecovery.Artifacts, types.RecoveredArtifact{
			Kind: "dex", Depth: 1, Status: "verified", SourceProofKind: "static_code_reconstruction",
			Metadata: map[string]string{"source_path": "assets/" + dir + "/[numeric-shards:1.mp4,2.png]"},
		})
	}
	for _, lang := range []Language{"en", "ru"} {
		opts := DefaultOptions()
		opts.Language = lang
		html := NewHTMLReporter(r).WithMarkdownOptions(opts).BuildHTML()
		for group, dir := range []string{"first", "second"} {
			for i, file := range []string{"1.mp4", "2.png"} {
				id := fmt.Sprintf("media-%d-fragment-%d", group, i)
				control := fmt.Sprintf(`name="media-assembly-%d" id="%s-select" aria-controls="%s"%s>`, group, id, id, ifStr(i == 0, " checked", ""))
				linked := fmt.Sprintf(`<label for="%s-select" title="assets/%s/%s">%s</label><div id="%s" data-media-fragment>`, id, dir, file, file, id)
				if strings.Count(html, control+linked) != 1 {
					t.Errorf("%s: fragment %s in %s lacks its own selectable panel", lang, file, dir)
				}
			}
		}
	}
}

func russianOptions() MarkdownOptions {
	opts := DefaultOptions()
	opts.Language = "ru"
	return opts
}
func russianReporter(result *types.AnalysisResult) *HTMLReporter {
	return NewHTMLReporter(result).WithMarkdownOptions(russianOptions())
}

func TestReportLanguageAndIndependentScores(t *testing.T) {
	r := types.NewAnalysisResult("Сводка.apk")
	item := func(kind finding.Kind, rule, severity string) finding.Finding {
		return finding.FromLegacy(finding.LegacyInput{Kind: kind, RuleID: rule, Category: "security", Title: rule, Severity: severity, Location: finding.Location{File: "Сводка.smali", Line: 3}})
	}
	malware := item(finding.KindMalware, "m", "high")
	r.Findings = []finding.Finding{malware, malware, item(finding.KindVulnerability, "v", "medium"), item(finding.KindInventory, "i", "critical")}
	for _, tc := range []struct {
		lang                Language
		code, vuln, malware string
	}{{"", "en", "Vulnerabilities", "Malware"}, {"en", "en", "Vulnerabilities", "Malware"}, {"ru", "ru", "Уязвимости", "Вредоносный код"}} {
		opts := DefaultOptions()
		opts.Language = tc.lang
		output := NewHTMLReporter(r).WithMarkdownOptions(opts).BuildHTML()
		if strings.Contains(output, "How the scores work") || strings.Contains(output, "Как рассчитаны баллы") {
			t.Errorf("%s: obsolete score explanation is visible", tc.code)
		}
		for _, want := range []string{`lang="` + tc.code + `"`, `value="10" aria-label="` + tc.vuln, `value="70" aria-label="` + tc.malware, "Сводка.apk", "Сводка.smali"} {
			if !strings.Contains(output, want) {
				t.Errorf("%s: missing %q", tc.code, want)
			}
		}
	}
}
