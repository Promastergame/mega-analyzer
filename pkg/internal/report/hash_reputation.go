package report

import (
	"fmt"
	"html"
	"net/url"

	"mega-analyzer/pkg/internal/types"
)

const virusTotalFileURL = "https://www.virustotal.com/gui/file/"

func hashReputationStatus(lang Language, entry types.HashReputation) string {
	switch entry.Status {
	case "checked":
		return fmt.Sprintf(lang.pick("Malicious detections: %d / %d", "Вредоносных детектов: %d / %d"), entry.Malicious, entry.Total)
	case "not_found":
		return lang.pick("Hash absent from VirusTotal", "Хеш отсутствует в VirusTotal")
	case "unauthorized":
		return lang.pick("VirusTotal denied API access", "VirusTotal отклонил доступ к API")
	case "rate_limited":
		return lang.pick("VirusTotal request limit reached", "Достигнут лимит запросов VirusTotal")
	case "unavailable":
		return lang.pick("Lookup unavailable", "Проверка недоступна")
	default:
		return lang.pick("No lookup result", "Нет результата проверки")
	}
}

func (r *HTMLReporter) buildHashReputation(w htmlWriter, entries []types.HashReputation) {
	if len(entries) == 0 {
		return
	}
	lang := r.mdOpts.Language
	fmt.Fprintf(w, `<details class="recovered-analysis" id="hash-reputation"><summary><strong>%s</strong></summary><ul>`,
		lang.pick("SHA-256 reputation", "Репутация по SHA-256"))
	for _, entry := range entries {
		fmt.Fprintf(w, `<li>%s · %s · <a href="%s" rel="noopener noreferrer"><code>%s</code></a></li>`,
			html.EscapeString(entry.Kind), html.EscapeString(hashReputationStatus(lang, entry)), virusTotalFileURL+url.PathEscape(entry.SHA256), html.EscapeString(entry.SHA256))
	}
	w.WriteString(`</ul></details>`)
}

func (r *MarkdownRenderer) renderHashReputation(entries []types.HashReputation) {
	if len(entries) == 0 {
		return
	}
	lang := r.opts.Language
	fmt.Fprintf(r.sb, "## %s\n\n", lang.pick("SHA-256 reputation", "Репутация по SHA-256"))
	for _, entry := range entries {
		fmt.Fprintf(r.sb, "- %s · %s · [`%s`](%s)\n", mdCell(entry.Kind), hashReputationStatus(lang, entry), mdCell(entry.SHA256), virusTotalFileURL+url.PathEscape(entry.SHA256))
	}
	r.sb.WriteString("\n")
}
