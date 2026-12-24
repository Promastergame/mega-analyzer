package report

import (
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strings"
)

// buildOnlineProbeSection renders the opt-in live Firebase probe. Every
// entry is badged "Live network probe" so network-obtained evidence is
// never confused with static artifact evidence. Remote Config values are
// previewed only (15 keys, 200-char values, ~2 KiB total); the full
// payload lives in online/firebase_probe.json.
func (r *HTMLReporter) buildOnlineProbeSection(sb htmlWriter, view HTMLReportView) {
	op := view.Report.OnlineProbe
	targets := view.Report.FirebaseProbeTargets
	if (op == nil || !op.Enabled) && targets == nil {
		return
	}
	sb.WriteString(`<section class="section" id="online-probe">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>%s</span> <span class="ctx-badge ctx-sdk">%s</span></h2>`,
		icon("box"), r.ui("Online Firebase probe"), r.ui("Live network probe")))
	sb.WriteString(`<p class="section-desc">` + r.ui("Live responses fetched at scan time with --online-firebase; not derived from the artifact alone.") + `</p>`)

	if targets != nil {
		// Offline-extracted probe targets + click-to-check proxy button.
		// The full key is embedded for the proxy call; the visible line
		// shows only a masked preview.
		payload, _ := json.Marshal(map[string]string{
			"dbUrl": targets.DBURL, "apiKey": targets.APIKey, "projectNumber": targets.ProjectNumber,
			"appId": targets.AppID, "packageName": targets.PackageName, "certSha1": targets.CertSHA1,
		})
		sb.WriteString(`<script type="application/json" id="firebase-probe-targets">` + string(payload) + `</script>`)
		var what []string
		if targets.DBURL != "" {
			what = append(what, "RTDB <code>"+html.EscapeString(targets.DBURL)+"</code>")
		}
		if targets.ProjectNumber != "" {
			what = append(what, "project <code>"+html.EscapeString(targets.ProjectNumber)+"</code>")
		}
		if targets.APIKey != "" {
			masked := targets.APIKey
			if len(masked) > 8 {
				masked = masked[:4] + "…" + masked[len(masked)-4:]
			}
			what = append(what, "api key <code>"+html.EscapeString(masked)+"</code>")
		}
		fmt.Fprintf(sb, `<p>%s: %s</p><p><button type="button" id="firebase-probe-btn" class="filter-btn">%s</button></p><div id="firebase-probe-result"></div>`,
			r.ui("Probe targets extracted offline"), strings.Join(what, " · "), r.ui("Check live (via proxy)"))
	}
	if op == nil || !op.Enabled {
		sb.WriteString(`</section>`)
		return
	}

	if op.RTDB != nil {
		fmt.Fprintf(sb, `<p><strong>%s</strong> <code>%s</code> — %s (HTTP %d)`,
			r.ui("Realtime Database"), html.EscapeString(op.RTDB.URL), html.EscapeString(r.mdOpts.Language.reportLabel(op.RTDB.Classification)), op.RTDB.StatusCode)
		if len(op.RTDB.TopLevelKeys) > 0 {
			fmt.Fprintf(sb, `<br>%s: <code>%s</code>`, r.ui("Top-level keys"), html.EscapeString(strings.Join(op.RTDB.TopLevelKeys, ", ")))
		}
		sb.WriteString(`</p>`)
	}
	if op.RemoteConfig != nil && op.RemoteConfig.StatusCode == 200 {
		rc := op.RemoteConfig
		fmt.Fprintf(sb, `<p><strong>%s</strong> — %s, templateVersion %s, %d %s.</p>`,
			r.ui("Remote Config"), html.EscapeString(rc.State), html.EscapeString(rc.TemplateVersion), rc.TotalEntries, r.ui("entries"))
		keys := make([]string, 0, len(rc.Entries))
		for k := range rc.Entries {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		preview := 0
		sb.WriteString(`<div class="recovery-table"><table><tbody>`)
		for _, k := range keys {
			if preview >= 15 || preview > 2048 {
				break
			}
			v := rc.Entries[k]
			if len(v) > 200 {
				v = v[:200] + "…"
			}
			preview += len(k) + len(v)
			fmt.Fprintf(sb, `<tr><td><code>%s</code></td><td><code>%s</code></td></tr>`, html.EscapeString(k), html.EscapeString(v))
		}
		sb.WriteString(`</tbody></table></div><p><a href="online/firebase_probe.json">online/firebase_probe.json</a></p>`)
	}
	if len(op.Findings) > 0 {
		sb.WriteString(`<ul>`)
		for _, f := range op.Findings {
			fmt.Fprintf(sb, `<li><strong>[%s]</strong> %s <code>%s</code> — %s</li>`,
				html.EscapeString(strings.ToUpper(f.Severity)), html.EscapeString(f.Title), html.EscapeString(f.RuleID), html.EscapeString(f.Description))
		}
		sb.WriteString(`</ul>`)
	}
	if len(op.IOCs) > 0 {
		fmt.Fprintf(sb, `<p>%s: <code>%s</code></p>`, r.ui("Live IOC hosts"), html.EscapeString(strings.Join(op.IOCs, ", ")))
	}
	if len(op.Errors) > 0 {
		fmt.Fprintf(sb, `<p>%s: %s</p>`, r.ui("Probe errors"), html.EscapeString(strings.Join(op.Errors, "; ")))
	}
	sb.WriteString(`</section>`)
}
