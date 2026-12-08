package report

import (
	"fmt"
	"html"
	"path"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// RecoveredComponentView is a manifest/class join, not a separate risk card.
// The original per-component evidence remains in the canonical JSON findings.
type RecoveredComponentView struct {
	Class, Kind string
	SDK         bool
	Manifest    finding.Location
	Definition  finding.Location
	Callbacks   []finding.Evidence
	Actions     []string
}

func (b *ViewBuilder) buildRecoveredComponents() []RecoveredComponentView {
	if b.result == nil {
		return nil
	}
	var rows []RecoveredComponentView
	seen := map[string]bool{}
	for _, item := range b.result.Findings {
		if item.RuleID != finding.RuleRecoveredComponent {
			continue
		}
		var row RecoveredComponentView
		for _, ev := range item.Evidence {
			switch ev.Type {
			case "manifest_component":
				row.Manifest = ev.Location
				row.Kind, _, _ = strings.Cut(ev.Snippet, " ")
			case "recovered_component_class":
				row.Definition, row.Class = ev.Location, ev.Snippet
			case "component_callback":
				row.Callbacks = append(row.Callbacks, ev)
			case "component_action":
				row.Actions = append(row.Actions, ev.Snippet)
			}
		}
		if row.Class == "" || row.Definition.File == "" {
			continue
		}
		key := row.Kind + "\x00" + row.Class + "\x00" + row.Definition.File
		if seen[key] {
			continue
		}
		seen[key] = true
		row.SDK = recoveredComponentSDK(row.Class, b.result.Files[row.Definition.File])
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, z := rows[i], rows[j]
		if a.SDK != z.SDK {
			return !a.SDK
		}
		if a.Class != z.Class {
			return a.Class < z.Class
		}
		if a.Kind != z.Kind {
			return a.Kind < z.Kind
		}
		return a.Definition.File < z.Definition.File
	})
	return rows
}

func recoveredComponentSDK(class string, file *types.FileAnalysis) bool {
	class = strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(class, "L"), ";"), "/", ".")
	for _, prefix := range []string{"androidx.", "android.support.", "com.google."} {
		if strings.HasPrefix(class, prefix) {
			return true
		}
	}
	return file != nil && (file.IsLibrary || file.SmaliClass != nil && file.SmaliClass.IsLibrary)
}

func recoveredComponentsCounts(rows []RecoveredComponentView) (app, sdk int) {
	for _, row := range rows {
		if row.SDK {
			sdk++
		} else {
			app++
		}
	}
	return
}

func recoveredComponentSource(row RecoveredComponentView) string {
	file, _, _ := strings.Cut(normalizePath(row.Definition.File), "#code/")
	file = path.Base(file)
	if len(file) == 68 && strings.HasSuffix(file, ".dex") {
		file = file[:12] + "…dex"
	}
	return file
}

func recoveredComponentCallbacks(row RecoveredComponentView) string {
	var names []string
	for _, callback := range row.Callbacks {
		name := callback.Location.Method
		if name == "" {
			name, _, _ = strings.Cut(callback.Snippet, "(")
		}
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func (r *MarkdownRenderer) renderRecoveredComponents(rows []RecoveredComponentView) {
	if len(rows) == 0 {
		return
	}
	lang := r.opts.Language
	app, sdk := recoveredComponentsCounts(rows)
	fmt.Fprintf(r.sb, "## %s\n\n", lang.pick("Recovered manifest components", "Восстановленные компоненты манифеста"))
	fmt.Fprintf(r.sb, lang.pick("Application: **%d**; SDK/library: **%d**. Class definitions confirm presence; runtime dispatch is unverified.\n\n", "Приложение: **%d**; SDK/библиотеки: **%d**. Определения классов подтверждают наличие; вызовы при запуске не проверены.\n\n"), app, sdk)
	fmt.Fprintf(r.sb, "| %s | %s | %s | %s | %s |\n|---|---|---|---|---|\n", lang.pick("Scope", "Группа"), lang.pick("Type", "Тип"), lang.pick("Class", "Класс"), lang.pick("Lifecycle methods", "Lifecycle-методы"), lang.pick("Recovered DEX", "Восстановленный DEX"))
	for _, row := range rows {
		group := lang.pick("Application", "Приложение")
		if row.SDK {
			group = lang.pick("SDK/library", "SDK/библиотека")
		}
		fmt.Fprintf(r.sb, "| %s | %s | `%s` | %s | `%s` |\n", group, codeRecoveryMD(unresolvedComponentKind(lang, row.Kind)), codeRecoveryMD(row.Class), codeRecoveryMD(recoveredComponentCallbacks(row)), codeRecoveryMD(recoveredComponentSource(row)))
	}
	r.sb.WriteString("\n")
}

func (r *HTMLReporter) buildRecoveredComponents(sb htmlWriter, rows []RecoveredComponentView) {
	if len(rows) == 0 {
		return
	}
	lang := r.mdOpts.Language
	app, sdk := recoveredComponentsCounts(rows)
	fmt.Fprintf(sb, `<section class="section" id="recovered-components"><h2 class="section-title">%s</h2>`, lang.pick("Recovered manifest components", "Восстановленные компоненты манифеста"))
	fmt.Fprintf(sb, `<details class="recovered-analysis"><summary>%s: <strong>%d</strong> · %s: <strong>%d</strong></summary><p>%s</p>`, lang.pick("Application", "Приложение"), app, lang.pick("SDK/library", "SDK/библиотеки"), sdk, lang.pick("Class definitions confirm presence; runtime dispatch is unverified. Full declaration and callback evidence remains in analysis.json.", "Определения классов подтверждают наличие; вызовы при запуске не проверены. Полные декларации и lifecycle-методы сохранены в analysis.json."))
	fmt.Fprintf(sb, `<div class="recovery-table"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>`, lang.pick("Scope", "Группа"), lang.pick("Type", "Тип"), lang.pick("Class", "Класс"), lang.pick("Lifecycle methods", "Lifecycle-методы"), lang.pick("Recovered DEX", "Восстановленный DEX"))
	for _, row := range rows {
		group := lang.pick("Application", "Приложение")
		if row.SDK {
			group = lang.pick("SDK/library", "SDK/библиотека")
		}
		fmt.Fprintf(sb, `<tr><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td><td title="%s"><code>%s</code></td></tr>`, group, html.EscapeString(unresolvedComponentKind(lang, row.Kind)), html.EscapeString(row.Class), html.EscapeString(recoveredComponentCallbacks(row)), html.EscapeString(codeRecoverySource(row.Definition.File)), html.EscapeString(recoveredComponentSource(row)))
	}
	sb.WriteString(`</tbody></table></div></details></section>`)
}

// Curation is deliberately confined to an exact code file/container. A HIGH
// control composite cannot hide observations in another class or recovered DEX.
type accessibilityCompositeCoverage map[string]bool

func compositeCodePath(target, file string) string {
	file = normalizePath(file)
	target = strings.TrimRight(normalizePath(target), "/")
	if target != "" && strings.HasPrefix(file, target+"/") {
		file = strings.TrimPrefix(file, target+"/")
	}
	return strings.TrimPrefix(file, "./")
}

func newAccessibilityCompositeCoverage(result *types.AnalysisResult) accessibilityCompositeCoverage {
	covered := accessibilityCompositeCoverage{}
	if result == nil {
		return covered
	}
	for _, item := range result.Findings {
		if item.RuleID != "android.rat.accessibility_control_overlay" || severityDisplayRank(item.Severity) < severityDisplayRank("high") {
			continue
		}
		for _, loc := range item.Locations {
			if strings.HasSuffix(strings.ToLower(loc.File), ".smali") {
				covered[compositeCodePath(result.TargetDir, loc.File)] = true
			}
		}
	}
	return covered
}

func (c accessibilityCompositeCoverage) hides(result *types.AnalysisResult, item finding.Finding) bool {
	if !strings.HasPrefix(item.RuleID, "legacy.accessibility_capability.") || !strings.EqualFold(item.Severity, "info") {
		return false
	}
	matched := false
	for _, loc := range item.Locations {
		if !strings.HasSuffix(strings.ToLower(loc.File), ".smali") {
			continue
		}
		if !c[compositeCodePath(result.TargetDir, loc.File)] {
			return false
		}
		matched = true
	}
	return matched
}

func (c accessibilityCompositeCoverage) filterLogRows(result *types.AnalysisResult, rows []filterLogRow) []filterLogRow {
	out := make([]filterLogRow, 0, len(rows))
	for _, row := range rows {
		m := row.finding.Original
		if m == nil {
			continue
		}
		rule := m.Metadata["rule_id"]
		if rule == finding.RuleRecoveredComponent {
			continue
		}
		if (rule == "" || strings.HasPrefix(rule, "legacy.accessibility_capability.")) && m.Category == types.CategoryAccessibilityCapability && m.Severity == types.SeverityInfo && c[compositeCodePath(result.TargetDir, m.File)] {
			continue
		}
		out = append(out, row)
	}
	return out
}
