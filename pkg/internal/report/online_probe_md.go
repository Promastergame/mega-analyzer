package report

import (
	"fmt"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// renderManifestSummary prints the compact component inventory line in
// Markdown (header twin of the HTML hero meta items).
func (r *MarkdownRenderer) renderManifestSummary(ms *types.ManifestSummary) {
	if ms == nil || ms.Activities+ms.Services+ms.Receivers+ms.Providers == 0 {
		return
	}
	lang := r.opts.Language
	var parts []string
	if ms.MainActivity != "" {
		parts = append(parts, fmt.Sprintf("%s `%s`", lang.pick("Main Activity", "Главная Activity"), ms.MainActivity))
	}
	if len(ms.Languages) > 0 {
		parts = append(parts, fmt.Sprintf("%s: %s", lang.pick("Languages", "Языки"), strings.Join(ms.Languages, "/")))
	}
	parts = append(parts, lang.pick(
		fmt.Sprintf("Exported: Activities %d/%d · Services %d/%d · Receivers %d/%d · Providers %d/%d", ms.ExportedActivities, ms.Activities, ms.ExportedServices, ms.Services, ms.ExportedReceivers, ms.Receivers, ms.ExportedProviders, ms.Providers),
		fmt.Sprintf("Экспортировано: Activities %d/%d · Services %d/%d · Receivers %d/%d · Providers %d/%d", ms.ExportedActivities, ms.Activities, ms.ExportedServices, ms.Services, ms.ExportedReceivers, ms.Receivers, ms.ExportedProviders, ms.Providers)))
	fmt.Fprintf(r.sb, "%s\n\n", strings.Join(parts, " · "))
}

// renderOnlineProbe prints the live Firebase probe outcome in Markdown:
// badged live findings, RTDB classification and a bounded Remote Config
// preview (full payload in online/firebase_probe.json).
func (r *MarkdownRenderer) renderOnlineProbe(op *types.OnlineProbeResult) {
	if op == nil || !op.Enabled {
		return
	}
	lang := r.opts.Language
	r.sb.WriteString("## " + lang.pick("Online Firebase probe", "Онлайн-проверка Firebase") + " (" + lang.pick("Live network probe", "Живой сетевой запрос") + ")\n\n")
	if op.RTDB != nil {
		fmt.Fprintf(r.sb, "- %s `%s` — %s (HTTP %d)\n", lang.pick("Realtime Database", "Realtime Database"), op.RTDB.URL, op.RTDB.Classification, op.RTDB.StatusCode)
	}
	if op.RemoteConfig != nil && op.RemoteConfig.StatusCode == 200 {
		rc := op.RemoteConfig
		fmt.Fprintf(r.sb, "- %s — %s, templateVersion %s, %d\n", lang.pick("Remote Config", "Remote Config"), rc.State, rc.TemplateVersion, rc.TotalEntries)
		keys := make([]string, 0, len(rc.Entries))
		for k := range rc.Entries {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		preview := 0
		for _, k := range keys {
			if preview >= 15 || preview > 2048 {
				break
			}
			v := rc.Entries[k]
			if len(v) > 200 {
				v = v[:200] + "…"
			}
			preview += len(k) + len(v)
			fmt.Fprintf(r.sb, "  - `%s` = `%s`\n", k, v)
		}
	}
	for _, f := range op.Findings {
		fmt.Fprintf(r.sb, "- **[%s]** %s (`%s`) — %s\n", strings.ToUpper(f.Severity), f.Title, f.RuleID, f.Description)
	}
	if len(op.IOCs) > 0 {
		fmt.Fprintf(r.sb, "- %s: %s\n", lang.pick("Live IOC hosts", "Живые IOC-хосты"), strings.Join(op.IOCs, ", "))
	}
	r.sb.WriteString("\n")
}
