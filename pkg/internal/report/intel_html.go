package report

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
)

func (r *HTMLReporter) buildStageFlow(w htmlWriter, v StaticIntelligenceView) {
	if len(v.Stages) < 2 {
		return
	}
	lang := r.mdOpts.Language
	fmt.Fprintf(w, `<div class="stage-flow" id="stage-flow"><h3>%s</h3><p class="section-desc">%s</p><ol class="stage-flow-list">`, lang.pick("Stage flow", "Цепочка этапов"), lang.pick("Containers linked by static recovery. Runtime execution is unverified.", "Связи контейнеров подтверждены статическим восстановлением. Исполнение на устройстве не проверялось."))
	for _, s := range v.Stages {
		w.WriteString(`<li>`)
		if s.Package != "" && s.Package != s.ID {
			fmt.Fprintf(w, `<span class="stage-number">%s</span><strong>%s</strong>`, html.EscapeString(s.ID), html.EscapeString(s.Package))
		} else {
			fmt.Fprintf(w, `<strong>%s</strong>`, html.EscapeString(s.ID))
		}
		if s.Source != "" {
			fmt.Fprintf(w, `<code>%s</code>`, html.EscapeString(s.Source))
		}
		if s.Recovery != "" {
			fmt.Fprintf(w, `<small>%s</small>`, html.EscapeString(s.Recovery))
		}
		if s.Parent != "" {
			fmt.Fprintf(w, `<small>%s: %s</small>`, lang.pick("Parent", "Родитель"), html.EscapeString(s.Parent))
		}
		if status := apkStageSigning(lang, s.APKSigning); status != "" {
			fmt.Fprintf(w, `<small>%s: %s</small>`, lang.pick("APK signing", "Подпись APK"), html.EscapeString(status))
		}
		w.WriteString(`</li>`)
	}
	w.WriteString(`</ol>`)
	hosts := []string{}
	for _, x := range v.IOCs {
		if strings.Contains(x.Role, "C2 / Exfil") {
			hosts = append(hosts, x.Value)
		}
	}
	if len(hosts) > 0 {
		fmt.Fprintf(w, `<p><strong>%s:</strong> <code>%s</code></p>`, lang.pick("C2 / Exfil candidates", "Кандидаты C2 / отправки данных"), html.EscapeString(strings.Join(hosts, ", ")))
	}
	w.WriteString(`</div>`)
}

func (r *HTMLReporter) buildIntelligence(w htmlWriter, v StaticIntelligenceView) {
	if len(v.IOCs) == 0 && len(v.Stages) == 0 {
		return
	}
	lang := r.mdOpts.Language
	w.WriteString(`<section class="section" id="ioc-summary"><h2 class="section-title">IOC Summary</h2>`)
	fmt.Fprintf(w, `<p class="section-desc">%s</p><div class="intel-actions">`, lang.pick("Static indicator candidates. Reference-only web pages, lure and store links are listed separately and excluded from the IOC block and CSV/STIX exports. No connection or maliciousness is implied by a reference alone.", "Кандидаты статических индикаторов. Справочные веб-страницы, приманки и магазины вынесены отдельно и исключены из блока IOC и экспорта CSV/STIX. Наличие ссылки само по себе не подтверждает соединение или вредоносность."))
	fmt.Fprintf(w, `<button class="action-btn" onclick="copyIOCs()">%s</button>`, lang.pick("Copy IOC block", "Копировать IOC"))
	for _, format := range []string{"json", "csv", "stix", "yara"} {
		fmt.Fprintf(w, `<button class="action-btn" onclick="exportIntel('%s')">%s</button>`, format, strings.ToUpper(format))
	}
	w.WriteString(`</div><pre id="ioc-copy-block" class="intel-copy">`)
	for _, x := range v.IOCs {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", html.EscapeString(x.Type), html.EscapeString(x.Value), html.EscapeString(x.Stage), html.EscapeString(x.Role))
	}
	w.WriteString(`</pre>`)
	if len(v.References) > 0 {
		fmt.Fprintf(w, `<details class="intel-details" id="ioc-context-references"><summary>%s (%d)</summary><p>%s</p><ul>`, lang.pick("Context references", "Контекстные ссылки"), len(v.References), lang.pick("These references are not blocking candidates. JSON retains them in the separate references collection.", "Эти ссылки не являются кандидатами для блокировки. JSON сохраняет их в отдельном массиве references."))
		for _, x := range v.References {
			_, role := networkIndicatorLabels(lang, NetworkIndicatorView{Kind: x.Type, Role: x.Role})
			fmt.Fprintf(w, `<li><code>%s</code> · %s · <code>%s</code></li>`, html.EscapeString(x.Value), html.EscapeString(role), html.EscapeString(x.Source))
			for _, proof := range x.RoleEvidence {
				fmt.Fprintf(w, `<li class="reference-provenance"><small>%s</small></li>`, html.EscapeString(proof))
			}
		}
		w.WriteString(`</ul></details>`)
	}
	if len(v.Stages) > 0 {
		fmt.Fprintf(w, `<h3>%s</h3><p class="section-desc">%s</p><div class="intel-table"><table><thead><tr><th>%s</th>`, lang.pick("Capability matrix", "Матрица возможностей"), lang.pick("Capabilities supported by static findings, grouped by container. Informational and SDK-only observations do not fill cells. Install, persistence and evasion require at least a medium finding or two independent app-code signals. Execution is unverified.", "Возможности по статическим находкам сгруппированы по контейнерам. Справочные наблюдения и сигналы только из SDK не заполняют ячейки. Для установки, закрепления и сокрытия нужна находка уровня MEDIUM или выше либо два независимых сигнала в коде приложения. Исполнение не подтверждено."), lang.pick("Stage", "Этап"))
		for _, label := range []string{lang.pick("Install / Lure", "Установка / приманка"), lang.pick("Persistence", "Закрепление"), lang.pick("Collection / Theft", "Сбор данных"), lang.pick("C2 / Exfil", "Связь / отправка"), lang.pick("Evasion", "Сокрытие")} {
			fmt.Fprintf(w, `<th>%s</th>`, label)
		}
		w.WriteString(`</tr></thead><tbody>`)
		for _, s := range v.Stages {
			fmt.Fprintf(w, `<tr><th>%s<br><small>%s</small></th>`, html.EscapeString(s.ID), html.EscapeString(s.Package))
			for _, cell := range s.Capabilities {
				w.WriteString(`<td>`)
				if len(cell) == 0 {
					w.WriteString("—")
				}
				for _, x := range cell {
					fmt.Fprintf(w, `<div>%s</div>`, html.EscapeString(x))
				}
				w.WriteString(`</td>`)
			}
			w.WriteString(`</tr>`)
		}
		w.WriteString(`</tbody></table></div>`)
	}
	if reach := v.Reachability; reach != nil && (reach.Methods > 0 || reach.Entries > 0) {
		fmt.Fprintf(w, `<details class="intel-details"><summary>%s · %d / %d</summary><p>%s: %d · %s: %d</p><p>%s</p></details>`, lang.pick("Reachable methods", "Достижимые методы"), reach.Reachable, reach.Methods, lang.pick("Manifest entries", "Точки входа манифеста"), reach.Entries, lang.pick("Unresolved calls", "Неразрешённые вызовы"), reach.UnresolvedCalls, html.EscapeString(lang.pick(reach.Limitations, "Статический граф включает прямые вызовы, наследование и создаваемые callback-классы. Отсутствие пути не доказывает мёртвый код: рефлексия, JNI и динамическая регистрация могут добавлять связи.")))
	}
	if f := v.Fingerprint; f.SHA256 != "" {
		fmt.Fprintf(w, `<details class="intel-details"><summary>%s</summary><p><code>%s</code></p><p>%s</p><ul>`, lang.pick("Builder / campaign fingerprint", "Фингерпринт билдера / кампании"), f.SHA256, lang.pick("Structural similarity only. Shared libraries, certificates or images do not prove a common operator.", "Структурное сходство. Общие библиотеки, сертификат или изображения не доказывают общего оператора."))
		const maxVisibleAssetFeatures = 10
		shownAssetFeatures, omittedAssetFeatures := 0, 0
		for _, x := range f.Features {
			if strings.HasPrefix(x, "asset:") {
				if shownAssetFeatures >= maxVisibleAssetFeatures {
					omittedAssetFeatures++
					continue
				}
				shownAssetFeatures++
			}
			fmt.Fprintf(w, `<li><code>%s</code></li>`, html.EscapeString(x))
		}
		if omittedAssetFeatures > 0 {
			message := lang.pick(
				fmt.Sprintf("%d additional asset hashes omitted from this list; the full list is available in the JSON export.", omittedAssetFeatures),
				fmt.Sprintf("Ещё %d хэшей ресурсов скрыто; полный список доступен в экспорте JSON.", omittedAssetFeatures),
			)
			fmt.Fprintf(w, `<li class="feature-summary"><small>%s</small></li>`, html.EscapeString(message))
		}
		w.WriteString(`</ul>`)
		if f.ResourceBuilderSHA256 != "" {
			fmt.Fprintf(w, `<p>%s: <code>%s</code></p>`, lang.pick("Resource builder profile (independent of package and certificate)", "Профиль ресурсов билдера (не зависит от пакета и сертификата)"), html.EscapeString(f.ResourceBuilderSHA256))
		}
		for _, x := range f.Matches {
			fmt.Fprintf(w, `<p>%s</p>`, html.EscapeString(x))
		}
		w.WriteString(`</details>`)
	}
	payload, _ := json.Marshal(intelligenceExports(v, r.result.Timestamp))
	fmt.Fprintf(w, `<script type="application/json" id="intel-export-data">%s</script></section>`, payload)
}
