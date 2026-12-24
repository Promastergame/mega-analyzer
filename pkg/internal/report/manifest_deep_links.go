package report

import (
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

func buildManifestDeepLinks(result *types.AnalysisResult) []types.ManifestDeepLink {
	if result == nil {
		return nil
	}
	var out []types.ManifestDeepLink
	seen := make(map[string]bool)
	for filePath, file := range result.Files {
		if file == nil {
			continue
		}
		for _, link := range file.ManifestDeepLinks {
			if link.File == "" {
				link.File = filePath
			}
			key, _ := json.Marshal(link)
			if !seen[string(key)] {
				seen[string(key)] = true
				out = append(out, link)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := json.Marshal(out[i])
		b, _ := json.Marshal(out[j])
		return string(a) < string(b)
	})
	return out
}

func manifestDeepLinkPaths(link types.ManifestDeepLink) string {
	var constraints []string
	for _, value := range link.Paths {
		constraints = append(constraints, "path="+value)
	}
	for _, value := range link.PathPrefixes {
		constraints = append(constraints, "prefix="+value)
	}
	for _, value := range link.PathPatterns {
		constraints = append(constraints, "pattern="+value)
	}
	return strings.Join(constraints, "; ")
}

func manifestDeepLinkState(lang Language, link types.ManifestDeepLink) string {
	var state []string
	if link.Browsable {
		state = append(state, "BROWSABLE")
	}
	if link.Exported {
		state = append(state, lang.pick("exported", "экспортирован"))
	} else {
		state = append(state, lang.pick("not exported", "не экспортирован"))
	}
	if !link.Enabled {
		state = append(state, lang.pick("disabled", "отключён"))
	}
	return strings.Join(state, ", ")
}

func manifestDeepLinkSource(link types.ManifestDeepLink) string {
	source := codeRecoverySource(link.File)
	if link.Line > 0 {
		source += fmt.Sprintf(":%d", link.Line)
	}
	return source
}

func (r *MarkdownRenderer) renderManifestDeepLinks(links []types.ManifestDeepLink) {
	if len(links) == 0 {
		return
	}
	lang := r.opts.Language
	fmt.Fprintf(r.sb, "## %s\n\n", lang.pick("Deep links", "Deep links / URI-схемы"))
	r.sb.WriteString(lang.pick("Custom VIEW schemes declared in the manifest. Runtime handling and malicious intent are not established. Host and path lists belong to the same intent filter.\n\n", "Пользовательские VIEW-схемы из манифеста. Обработка во время выполнения и вредоносное назначение не установлены. Списки хостов и путей относятся к одному intent-filter.\n\n"))
	fmt.Fprintf(r.sb, "| %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|\n", lang.pick("Scheme", "Схема"), lang.pick("Hosts", "Хосты"), lang.pick("Paths", "Пути"), lang.pick("Component", "Компонент"), lang.pick("State", "Состояние"), lang.pick("Source", "Источник"))
	for _, link := range links {
		fmt.Fprintf(r.sb, "| `%s://` | %s | %s | `%s` | %s | %s |\n", codeRecoveryMD(link.Scheme), codeRecoveryMD(strings.Join(link.Hosts, ", ")), codeRecoveryMD(manifestDeepLinkPaths(link)), codeRecoveryMD(link.Component), codeRecoveryMD(manifestDeepLinkState(lang, link)), codeRecoveryMD(manifestDeepLinkSource(link)))
	}
	r.sb.WriteString("\n")
}

func (r *HTMLReporter) buildManifestDeepLinks(sb htmlWriter, links []types.ManifestDeepLink) {
	if len(links) == 0 {
		return
	}
	lang := r.mdOpts.Language
	fmt.Fprintf(sb, `<section class="section" id="deep-links"><h2 class="section-title">%s</h2><p>%s</p><div class="recovery-table"><table><thead><tr>`, lang.pick("Deep links", "Deep links / URI-схемы"), lang.pick("Custom VIEW schemes declared in the manifest. Runtime handling and malicious intent are not established. Host and path lists belong to the same intent filter.", "Пользовательские VIEW-схемы из манифеста. Обработка во время выполнения и вредоносное назначение не установлены. Списки хостов и путей относятся к одному intent-filter."))
	for _, label := range []string{lang.pick("Scheme", "Схема"), lang.pick("Hosts", "Хосты"), lang.pick("Paths", "Пути"), lang.pick("Component", "Компонент"), lang.pick("State", "Состояние"), lang.pick("Source", "Источник")} {
		fmt.Fprintf(sb, "<th>%s</th>", html.EscapeString(label))
	}
	sb.WriteString(`</tr></thead><tbody>`)
	for _, link := range links {
		fmt.Fprintf(sb, `<tr><td><code>%s://</code></td><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>`, html.EscapeString(link.Scheme), html.EscapeString(strings.Join(link.Hosts, ", ")), html.EscapeString(manifestDeepLinkPaths(link)), html.EscapeString(link.Component), html.EscapeString(manifestDeepLinkState(lang, link)), html.EscapeString(manifestDeepLinkSource(link)))
	}
	sb.WriteString(`</tbody></table></div></section>`)
}
