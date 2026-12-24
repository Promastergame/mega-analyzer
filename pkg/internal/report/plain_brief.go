package report

import (
	"fmt"
	"html"

	"mega-analyzer/pkg/internal/finding"
)

type PlainBriefView struct {
	Headline, Meaning, Limit string
	Sources                  []briefSource
}

type briefSource struct {
	Label, Detail string
	Location      finding.Location
}

func briefEvidence(item TypedFindingView, kind string) (finding.Evidence, bool) {
	for _, ev := range item.EvidenceItems {
		if ev.Type == kind && ev.Location.File != "" {
			return ev, true
		}
	}
	return finding.Evidence{}, false
}

func (b *PlainBriefView) addSource(label, detail string, ev finding.Evidence) {
	b.Sources = append(b.Sources, briefSource{label, detail, ev.Location})
}

const malwareBriefScoreThreshold = 30

func malwareBriefSources(items []TypedFindingView, lang Language) []briefSource {
	var sources []briefSource
	seen := make(map[string]bool)
	// Typed findings are already severity-sorted by the view builder. Keep
	// higher-severity evidence first even when given a prebuilt view.
	for rank := severityDisplayRank("critical"); rank >= severityDisplayRank("low"); rank-- {
		for _, item := range items {
			if item.Kind != string(finding.KindMalware) || severityDisplayRank(item.Severity) != rank || seen[item.RuleID] {
				continue
			}
			var loc finding.Location
			for _, ev := range item.EvidenceItems {
				if ev.Location.File != "" {
					loc = ev.Location
					break
				}
			}
			if loc.File == "" && item.File != "" {
				loc = finding.Location{File: item.File, Line: item.Line}
			}
			if loc.File == "" {
				continue
			}
			sources = append(sources, briefSource{lang.pick("Malware signal", "Признак вредоносности"), item.Title, loc})
			seen[item.RuleID] = true
			if len(sources) == plainBriefSourceLimit {
				return sources
			}
		}
	}
	return sources
}

func buildPlainBrief(view ReportView, lang Language) PlainBriefView {
	var b PlainBriefView
	malwareScore := 0
	if view.Suspicion.Profile != nil && view.Suspicion.Profile.Scores != nil {
		malwareScore = view.Suspicion.Profile.Scores.Malware
	}
	var components []finding.Evidence
	var bootReceiver string
	var malware, defect, mediaWitness *TypedFindingView
	var smsCatalog, smsUI, loader, definition, shards, receiver, instance, invocation finding.Evidence
	for i := range view.TypedFindings {
		item := &view.TypedFindings[i]
		switch item.RuleID {
		case finding.RuleRecoveredComponent:
			if ev, ok := briefEvidence(*item, "recovered_component_class"); ok {
				if callback, ok := briefEvidence(*item, "component_callback"); ok {
					ev = callback
					for _, action := range item.EvidenceItems {
						if !recoveredComponentSDK(callback.Location.Class, nil) && action.Type == "component_action" && action.Snippet == "android.intent.action.BOOT_COMPLETED" && callback.Location.Method == "onReceive" && action.Location.Class == callback.Location.Class {
							bootReceiver = callback.Location.Class
						}
					}
				}
				components = append(components, ev)
			}
		case finding.RuleSMSRequestCatalog:
			if catalog, ok := briefEvidence(*item, "sms_request_templates"); ok && catalog.Count >= 2 {
				if ui, ok := briefEvidence(*item, "phone_attack_ui"); ok && smsUI.Type == "" {
					smsCatalog, smsUI = catalog, ui
				}
			}
		case finding.RuleMediaLoaderTarget:
			target, t := briefEvidence(*item, "loader_target")
			class, c := briefEvidence(*item, "recovered_class")
			parts, p := briefEvidence(*item, "media_shards")
			prefer := mediaWitness == nil || item.Kind == string(finding.KindMalware) && mediaWitness.Kind != item.Kind
			if prefer && t && c && p && parts.Count >= 2 && target.Snippet != "" && target.Snippet == class.Snippet {
				loader, definition, shards, mediaWitness = target, class, parts, item
				instance, _ = briefEvidence(*item, "loader_instantiation")
				invocation, _ = briefEvidence(*item, "payload_reflective_invoke")
			}
		case "manifest.sms_boot_receiver_declarations":
			receiver, _ = briefEvidence(*item, "manifest_receiver_capability")
		}
		if item.Kind == string(finding.KindMalware) && severityDisplayRank(item.Severity) >= severityDisplayRank("low") &&
			(malware == nil || severityDisplayRank(item.Severity) > severityDisplayRank(malware.Severity)) {
			malware = item
		}
		if item.Kind == "vulnerability" && defect == nil {
			defect = item
		}
	}
	for _, row := range view.RecoveredComponents {
		ev := finding.NewEvidence("recovered_component_class", "Class definition in recovered DEX", row.Class, row.Definition)
		if len(row.Callbacks) > 0 {
			ev = row.Callbacks[0]
			for _, action := range row.Actions {
				if !row.SDK && row.Kind == "receiver" && action == "android.intent.action.BOOT_COMPLETED" && ev.Location.Method == "onReceive" {
					bootReceiver = row.Class
				}
			}
		}
		components = append(components, ev)
	}
	strongMalware := malwareScore >= malwareBriefScoreThreshold || malware != nil && severityDisplayRank(malware.Severity) >= severityDisplayRank("medium")
	weakMalware := !strongMalware && (malwareScore > 0 || malware != nil)
	dropper := strongMalware && instance.Type != "" && mediaWitness != nil && mediaWitness.Kind == string(finding.KindMalware)
	switch {
	case dropper:
		b.Headline = lang.pick("Android dropper indicators", "Признаки Android-дроппера")
		b.Meaning = fmt.Sprintf(lang.pick("A DEX recovered from %d media-named files defines %s. The app passes the result of loadClass to Class.newInstance.", "Из %d файлов с расширением медиа восстановлен DEX с классом %s. Результат loadClass используется в вызове Class.newInstance."), shards.Count, loader.Snippet)
		if invocation.Type != "" {
			b.Meaning += " " + lang.pick("The app resolves a method on that class and passes the new instance to Method.invoke.", "Приложение находит метод этого класса и передаёт созданный экземпляр в Method.invoke.")
		}
		b.Limit = lang.pick("The family and runtime behavior of the loaded code remain undetermined.", "Семейство и поведение загружаемого кода при запуске пока не установлены.")
	case strongMalware:
		b.Headline = lang.text("Malware indicators detected")
		b.Meaning = lang.pick("These indicators come from static analysis. Runtime behavior has not been observed.", "Признаки обнаружены при статическом анализе. Поведение при запуске не наблюдалось.")
	case weakMalware:
		b.Headline = lang.pick("Low-confidence malware heuristics", "Слабые эвристические признаки вредоносности")
		b.Meaning = lang.pick("The available indicators alone do not establish malicious behavior.", "Этих признаков недостаточно, чтобы утверждать, что образец ведёт себя вредоносно.")
	case smsUI.Type != "":
		b.Headline = lang.text("SMS flooding tool indicators")
		b.Meaning = lang.text("The app offers to target a phone number and bundles request templates for sending it SMS.")
		b.Limit = lang.text("The APK does not establish delivery or impact on the recipient.")
	case loader.Type != "":
		b.Headline = lang.text("Executable code in media files")
		b.Meaning = fmt.Sprintf(lang.text("DEX is split into %d %s. The loadClass call names class %s from this DEX."), shards.Count, fragmentWord(shards.Count, lang), loader.Snippet)
		b.Limit = lang.text("Execution of this code has not been observed.")
	case view.RiskSummary.Inconclusive:
		b.Headline = lang.text("Partial code coverage")
		b.Meaning = lang.text("Only the available code contributes to this assessment.")
	case defect != nil:
		b.Headline = lang.text("Potential vulnerability in the code")
		b.Meaning = lang.text("The finding details identify the code location and conditions.")
	case view.Summary.RiskLabel == "REVIEW":
		b.Headline = lang.text("Operations with unresolved context")
		b.Meaning = lang.text("The findings list includes the calls and code locations.")
	case len(view.TypedFindings) > 0 || len(view.RecoveredComponents) > 0 || view.Suspicion.Profile != nil && view.Suspicion.Score == 0:
		b.Headline = lang.text("No threats identified in the inspected code")
		if view.Meta.BinaryTarget {
			b.Meaning = lang.pick("This assessment covers the inspected contents of the binary.", "Оценка относится только к проверенному содержимому файла.")
		} else {
			b.Meaning = lang.text("This assessment covers the available code and resources in the APK.")
		}
	default:
		// Legacy reports may contain a score without typed evidence.
		return b
	}
	// A malware headline must not borrow evidence from vulnerabilities,
	// SDK inventory, or other independently reported capabilities.
	addMediaSources := func() {
		b.addSource(lang.text("DEX fragments"), fmt.Sprintf(lang.text("Files containing parts of DEX: %d."), shards.Count), shards)
		b.addSource(lang.text("Loader call"), loader.Snippet, loader)
		b.addSource(lang.text("Class definition"), definition.Snippet, definition)
		if instance.Type != "" {
			b.addSource(lang.pick("Class instantiation", "Создание экземпляра"), "Class.newInstance", instance)
		}
		if invocation.Type != "" {
			b.addSource(lang.pick("Reflective invocation", "Вызов метода"), "Method.invoke", invocation)
		}
	}
	if strongMalware || weakMalware {
		if dropper {
			addMediaSources()
			for _, src := range malwareBriefSources(view.TypedFindings, lang) {
				if len(b.Sources) == plainBriefSourceLimit {
					break
				}
				if src.Detail != mediaWitness.Title {
					b.Sources = append(b.Sources, src)
				}
			}
		} else {
			b.Sources = malwareBriefSources(view.TypedFindings, lang)
		}
		return b
	}
	if smsUI.Type != "" {
		b.addSource(lang.text("Request templates"), fmt.Sprintf(lang.text("Sites with phone request templates: %d."), smsCatalog.Count), smsCatalog)
		b.addSource(lang.text("Interface text"), lang.text("The resources contain a control to start an attack and a message about the selected phone number."), smsUI)
	}
	if loader.Type != "" {
		addMediaSources()
		if receiver.Type != "" {
			b.addSource(lang.text("Android receivers"), lang.text("The manifest declares SMS reception permission and receivers for incoming SMS and device boot."), receiver)
			if malware == nil && smsUI.Type == "" {
				if bootReceiver == "" {
					b.Meaning += " " + lang.text("The manifest also declares SMS and boot receivers.")
				}
				b.Limit = lang.text("Module execution, SMS delivery and forwarding have not been observed.")
			}
		}
	}
	b.Sources = prioritizeBriefSources(view.TypedFindings, b.Sources, lang)
	if len(components) > 0 {
		if b.Headline == "" {
			b.Headline = lang.pick("Manifest components in recovered code", "Компоненты манифеста во вложенном коде")
		}
		b.Meaning += fmt.Sprintf(lang.pick(" The recovered code defines %d components declared in the manifest.", " Компонентов из манифеста с реализацией во вложенном коде — %d."), len(components))
		if bootReceiver != "" {
			b.Meaning += fmt.Sprintf(lang.pick(" The boot receiver %s defines onReceive in the recovered DEX.", " В классе %s объявлен метод onReceive для события загрузки устройства."), bootReceiver)
		}
		for _, ev := range components {
			if len(b.Sources) >= plainBriefSourceLimit {
				break
			}
			b.addSource(lang.pick("Component implementation", "Реализация компонента"), ev.Location.Class, ev)
		}
	}
	if defect != nil && len(b.Sources) == 0 && len(defect.EvidenceItems) > 0 {
		b.addSource(lang.pick("Vulnerability", "Уязвимость"), defect.Title, defect.EvidenceItems[0])
	}
	return b
}

func fragmentWord(count int, lang Language) string {
	if lang != "ru" {
		if count == 1 {
			return "fragment"
		}
		return "fragments"
	}
	if count%100 < 11 || count%100 > 14 {
		switch count % 10 {
		case 1:
			return "фрагмент"
		case 2, 3, 4:
			return "фрагмента"
		}
	}
	return "фрагментов"
}

func briefLocation(loc finding.Location) string {
	source := normalizePath(loc.File)
	if loc.Line > 0 {
		return fmt.Sprintf("%s:%d", source, loc.Line)
	}
	return source
}

func (r *HTMLReporter) buildPlainBrief(w htmlWriter, view ReportView) {
	b := view.PlainBrief
	if b.Headline == "" {
		return
	}
	w.WriteString(`<section class="plain-brief" aria-labelledby="brief-title"><div class="brief-body">`)
	fmt.Fprintf(w, `<h2 id="brief-title">%s</h2><p class="brief-meaning">%s</p>`, html.EscapeString(b.Headline), html.EscapeString(b.Meaning))
	if b.Limit != "" {
		fmt.Fprintf(w, `<p class="brief-limit">%s</p>`, html.EscapeString(b.Limit))
	}
	if len(b.Sources) > 0 {
		label := r.ui("Sources in APK")
		if view.Meta.BinaryTarget {
			label = r.mdOpts.Language.pick("Sources in binary", "Источники в файле")
		}
		w.WriteString(`<details class="brief-sources"><summary>` + label + `</summary><dl>`)
		for _, src := range b.Sources {
			fmt.Fprintf(w, `<dt>%s</dt><dd><span>%s</span><code>%s</code></dd>`, html.EscapeString(src.Label), html.EscapeString(src.Detail), html.EscapeString(briefLocation(src.Location)))
		}
		w.WriteString("</dl></details>")
	}
	w.WriteString("</div></section>")
}

func (r *MarkdownRenderer) renderPlainBrief(b PlainBriefView) {
	if b.Headline == "" {
		return
	}
	fmt.Fprintf(r.sb, "## %s\n\n<p>%s</p>\n\n", b.Headline, html.EscapeString(b.Meaning))
	for _, src := range b.Sources {
		fmt.Fprintf(r.sb, "- **%s** · <code>%s</code> · <code>%s</code>\n", src.Label, codeRecoveryMD(src.Detail), codeRecoveryMD(briefLocation(src.Location)))
	}
	if len(b.Sources) > 0 {
		r.sb.WriteString("\n")
	}
	if b.Limit != "" {
		fmt.Fprintf(r.sb, "%s\n\n", b.Limit)
	}
}
