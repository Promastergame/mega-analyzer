package report

import (
	"fmt"
	"html"
	"path"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func codeRecoveryStatus(summary *types.CodeRecoverySummary) string {
	if summary.Status == "incomplete" || summary.UnresolvedSources > 0 || summary.Budgeted > 0 {
		return "Incomplete: some embedded code remains unresolved."
	}
	return "Supported recovery checks completed."
}

func recoveredConfigCount(summary *types.CodeRecoverySummary) int {
	count := 0
	for _, artifact := range summary.Artifacts {
		if artifact.Kind == "json" {
			count++
		}
	}
	return max(summary.ConfigPayloads, count)
}

// Human-facing reports carry relative provenance, not extraction directories
// or links to executable samples. Full local artifact paths remain in JSON.
func codeRecoverySource(source string) string {
	source = strings.ReplaceAll(source, "\\", "/")
	if strings.HasPrefix(source, "/") || (len(source) > 1 && source[1] == ':') {
		return path.Base(source)
	}
	return source
}

func codeRecoveryReason(reason string) string {
	reason = strings.ToLower(reason)
	switch {
	case strings.Contains(reason, "json still contains") && strings.Contains(reason, "enc:"):
		return "The outer JSON was recovered and scanned; nested ENC values remain encrypted because no supported decoder was proven."
	case strings.Contains(reason, "metadata xor did not recover"):
		return "The envelope was recognized, but the metadata XOR did not produce valid JSON. No additional payload type is inferred."
	case strings.Contains(reason, "envelope has no configuration mapping"):
		return "The envelope has no metadata mapping. Its contents remain unknown."
	case strings.Contains(reason, "disabled"):
		return "The selected profile disables embedded code recovery."
	case strings.Contains(reason, "budget"), strings.Contains(reason, "limit"):
		return "Recovery reached its configured resource limit."
	case strings.Contains(reason, "cancel"), strings.Contains(reason, "deadline"):
		return "Recovery stopped before completion."
	case strings.Contains(reason, "certificate"):
		return "A matching APK signing certificate key was not available."
	case strings.Contains(reason, "pure method"):
		return "The key factory could not be evaluated with concrete inputs."
	case strings.Contains(reason, "checksum"), strings.Contains(reason, "invalid"), strings.Contains(reason, "mismatch"), strings.Contains(reason, "validation"), strings.Contains(reason, "conflicting"), strings.Contains(reason, "overlapping"):
		return "The embedded payload did not pass format or checksum validation."
	default:
		return "This source could not be fully recovered or scanned. Details are in the JSON export (-json-export=full)."
	}
}

func codeRecoveryMD(value string) string {
	return strings.ReplaceAll(html.EscapeString(mdCell(value)), "`", "&#96;")
}

func codeRecoveryReconstructionMD(artifact types.RecoveredArtifact) string {
	value := artifact.Metadata["algorithm"]
	if artifact.SourceProofKind != "static_asset_decryption" {
		return codeRecoveryMD(value)
	}
	// The last part can carry a material runtime-selection limitation. Keep
	// the complete proof while escaping markup and Markdown table separators.
	value = strings.Join(strings.Fields(strings.ToValidUTF8(value, "\uFFFD")), " ")
	value = strings.ReplaceAll(value, "|", "\\|")
	return strings.ReplaceAll(html.EscapeString(value), "`", "&#96;")
}

func codeRecoverySelectionLimit(lang Language, artifact types.RecoveredArtifact) string {
	if artifact.Metadata["selection_limit"] == "" && !strings.Contains(artifact.Metadata["algorithm"], "runtime filename selection unverified") {
		return ""
	}
	return lang.pick("The asset matches the proven filename pattern; runtime filename selection is unverified.",
		"Ассет соответствует доказанному шаблону имени; выбор файла во время работы приложения не установлен.")
}

type recoveredCodeFindings struct {
	inside  []TypedFindingView
	loaders []TypedFindingView
}

func indexRecoveredCodeFindings(items []TypedFindingView) map[string]recoveredCodeFindings {
	indexed := make(map[string]recoveredCodeFindings)
	for _, item := range items {
		if key := recoveredCodeFindingKey(item.File); key != "" {
			entry := indexed[key]
			entry.inside = append(entry.inside, item)
			indexed[key] = entry
		}
		if item.RuleID == finding.RuleMediaLoaderTarget {
			for _, evidence := range item.EvidenceItems {
				if evidence.Type != "recovered_class" {
					continue
				}
				if key := recoveredCodeFindingKey(evidence.Location.File); key != "" {
					entry := indexed[key]
					entry.loaders = append(entry.loaders, item)
					indexed[key] = entry
					break
				}
			}
		}
	}
	return indexed
}

func recoveredCodeFindingKey(file string) string {
	file, ok := strings.CutPrefix(normalizePath(file), "recovered_code/")
	if !ok {
		return ""
	}
	file, _, _ = strings.Cut(file, "#code/")
	file, _, _ = strings.Cut(file, "!/")
	return file
}

func recoveredCodeFile(artifact types.RecoveredArtifact) string {
	ext := artifact.Kind
	if ext == "elf" {
		ext = "so"
	}
	return artifact.SHA256 + "." + ext
}

func recoveredCodeLocation(item TypedFindingView) string {
	file := codeRecoverySource(item.File)
	if _, inner, ok := strings.Cut(file, "#code/"); ok {
		file = inner
	}
	if item.Line > 0 {
		file += ":" + strconv.Itoa(item.Line)
	}
	return file
}

func recoveredDEXCoverage(lang Language, analysis *types.RecoveredDEXAnalysis) string {
	return fmt.Sprintf(lang.pick("Classes analyzed: %d of %d. Methods analyzed: %d.", "Проанализировано классов: %d из %d. Методов: %d."),
		analysis.AnalyzedClasses, analysis.TotalClasses, analysis.AnalyzedMethods)
}

func knownAssetArchiveDescription(lang Language, archive types.KnownAssetArchive) string {
	en := fmt.Sprintf("Ren'Py asset archive (%s, %d entries listed, %d bytes)", archive.Format, archive.Entries, archive.Size)
	ru := fmt.Sprintf("Архив ассетов Ren'Py (%s, перечислено записей: %d, %d байт)", archive.Format, archive.Entries, archive.Size)
	return lang.pick(en, ru)
}

const unresolvedComponentsTitleEN = "Manifest components with no class found"
const unresolvedComponentsTitleRU = "Компоненты манифеста без найденного класса"

func unresolvedComponentKind(lang Language, kind string) string {
	switch kind {
	case "activity":
		return lang.pick("Activity", "Активность")
	case "service":
		return lang.pick("Service", "Служба")
	case "receiver":
		return lang.pick("Broadcast receiver", "Приёмник событий")
	case "provider":
		return lang.pick("Content provider", "Поставщик данных")
	default:
		return kind
	}
}

func unresolvedComponentLocation(component types.UnresolvedManifestComponent) string {
	if component.Line > 0 {
		return fmt.Sprintf("AndroidManifest.xml:%d", component.Line)
	}
	return "AndroidManifest.xml"
}

func unresolvedComponentsScope(lang Language) string {
	return lang.pick("Class lookup covers the code inspected in this scan, including recovered DEX.",
		"Поиск охватывает код, изученный в этом запуске, включая восстановленные DEX.")
}

func (r *MarkdownRenderer) renderCodeRecovery(summary *types.CodeRecoverySummary, findings []TypedFindingView) {
	if summary == nil {
		return
	}
	r.sb.WriteString("## Embedded Code Recovery\n\n")
	fmt.Fprintf(r.sb, "**%s** Recovered images were validated and analyzed statically.\n\n", codeRecoveryStatus(summary))
	fmt.Fprintf(r.sb, "- Payloads: **%d APK, %d DEX, %d native ELF**\n- %s: **%d**\n- Additional code analyzed: **%d classes, %d methods**\n- Decoded string call sites: **%d**\n- Unresolved sources: **%d**; resource-limit events: **%d**\n\n",
		summary.APKPayloads, summary.DEXPayloads, summary.NativePayloads, r.opts.Language.pick("Recovered JSON configurations", "Восстановленные JSON-конфигурации"), recoveredConfigCount(summary), summary.RecoveredClasses, summary.RecoveredMethods, summary.DecodedStrings, summary.UnresolvedSources, summary.Budgeted)
	if len(summary.Artifacts) > 0 {
		r.sb.WriteString("| Type | Bytes | SHA-256 | Source | Reconstruction |\n|---|---|---|---|---|\n")
		for _, artifact := range summary.Artifacts {
			fmt.Fprintf(r.sb, "| %s | %d | `%s` | %s | %s |\n", codeRecoveryMD(strings.ToUpper(artifact.Kind)), artifact.Size,
				codeRecoveryMD(artifact.SHA256), codeRecoveryMD(codeRecoverySource(artifact.Metadata["source_path"])), codeRecoveryReconstructionMD(artifact))
		}
		r.sb.WriteString("\n")
		lang := r.opts.Language
		for _, artifact := range summary.Artifacts {
			if limit := codeRecoverySelectionLimit(lang, artifact); limit != "" {
				fmt.Fprintf(r.sb, "- `%s`: %s\n", codeRecoveryMD(codeRecoverySource(artifact.Metadata["source_path"])), limit)
			}
		}
		r.sb.WriteString("\n")
		indexed := indexRecoveredCodeFindings(findings)
		for _, artifact := range summary.Artifacts {
			file := recoveredCodeFile(artifact)
			items := indexed[file]
			if artifact.DEXAnalysis == nil && len(items.inside) == 0 && len(items.loaders) == 0 && len(artifact.Fragments) == 0 {
				continue
			}
			fmt.Fprintf(r.sb, "### %s `%s`\n\n", lang.pick("Analysis of", "Анализ файла"), codeRecoveryMD(file))
			if artifact.DEXAnalysis != nil {
				fmt.Fprintf(r.sb, "%s\n\n", recoveredDEXCoverage(lang, artifact.DEXAnalysis))
			}
			if len(artifact.Fragments) > 0 {
				fmt.Fprintf(r.sb, "| %s | %s | %s | %s | %s |\n|---|---|---:|---|---:|\n",
					lang.pick("Fragment", "Фрагмент"), lang.pick("Offset in joined data", "Смещение в сборке"),
					lang.pick("Bytes", "Байты"), lang.pick("First bytes (hex)", "Первые байты (hex)"),
					lang.pick("Entropy (bits per byte)", "Энтропия (бит/байт)"))
				for _, fragment := range artifact.Fragments {
					fmt.Fprintf(r.sb, "| `%s` | `0x%x` | %d | `%s` | %.2f |\n",
						codeRecoveryMD(fragment.Path), fragment.Offset, fragment.Size, codeRecoveryMD(fragment.PrefixHex), fragment.Entropy)
				}
				r.sb.WriteString("\n")
			}
			r.renderRecoveredCodeFindings(lang.pick("Findings in the recovered file", "Находки в восстановленном файле"), items.inside)
			r.renderRecoveredCodeFindings(lang.pick("Loading by the host app", "Загрузка из приложения"), items.loaders)
		}
	}
	for _, issue := range summary.Issues {
		fmt.Fprintf(r.sb, "- %s: %s\n", codeRecoveryMD(codeRecoverySource(issue.Source)), codeRecoveryReason(issue.Reason))
	}
	if len(summary.KnownAssetArchives) > 0 {
		lang := r.opts.Language
		fmt.Fprintf(r.sb, "\n%s\n\n", lang.pick("Known asset archives (classified by container magic, not media; not counted as unresolved recovery):", "Известные архивы ассетов (классифицированы по magic контейнера, а не по расширению; не считаются неразрешённым восстановлением):"))
		for _, archive := range summary.KnownAssetArchives {
			fmt.Fprintf(r.sb, "- `%s`: %s\n", codeRecoveryMD(codeRecoverySource(archive.Path)), codeRecoveryMD(knownAssetArchiveDescription(lang, archive)))
		}
	}
	if len(summary.UnresolvedComponents) > 0 {
		lang := r.opts.Language
		fmt.Fprintf(r.sb, "\n### %s\n\n%s\n\n", lang.pick(unresolvedComponentsTitleEN, unresolvedComponentsTitleRU), unresolvedComponentsScope(lang))
		for _, component := range summary.UnresolvedComponents {
			fmt.Fprintf(r.sb, "- %s · `%s` (`%s`)\n", codeRecoveryMD(unresolvedComponentKind(lang, component.Kind)),
				codeRecoveryMD(component.Class), unresolvedComponentLocation(component))
		}
	}
	r.sb.WriteString("\n---\n\n")
}

func (r *MarkdownRenderer) renderRecoveredCodeFindings(title string, items []TypedFindingView) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(r.sb, "**%s**\n\n", title)
	for _, item := range items {
		fmt.Fprintf(r.sb, "- %s · %s (`%s`)\n", codeRecoveryMD(r.opts.Language.reportLabel(item.Title)),
			codeRecoveryMD(r.opts.Language.findingSeverityLabel(item.Severity)), codeRecoveryMD(recoveredCodeLocation(item)))
	}
	r.sb.WriteString("\n")
}

func (r *HTMLReporter) buildCodeRecovery(sb htmlWriter, summary *types.CodeRecoverySummary, findings []TypedFindingView) {
	if summary == nil {
		return
	}
	sb.WriteString(`<section class="section" id="code-recovery"><h2 class="section-title">` + r.ui("Recovered code") + `</h2>`)
	if summary.Status == "incomplete" || summary.UnresolvedSources > 0 || summary.Budgeted > 0 {
		fmt.Fprintf(sb, `<p class="brief-limit">`+r.ui("Some embedded code could not be inspected. Unresolved sources: %d. Resource limits reached: %d.")+`</p>`, summary.UnresolvedSources, summary.Budgeted)
	}
	fmt.Fprintf(sb, `<dl class="recovery-stats"><div><dt>DEX</dt><dd>%d</dd></div><div><dt>APK</dt><dd>%d</dd></div><div><dt>ELF</dt><dd>%d</dd></div><div><dt>`+r.mdOpts.Language.pick("JSON configs", "JSON-конфигурации")+`</dt><dd>%d</dd></div><div><dt>`+r.ui("Classes")+`</dt><dd>%d</dd></div><div><dt>`+r.ui("Methods")+`</dt><dd>%d</dd></div><div><dt>`+r.ui("Decoded string call sites")+`</dt><dd>%d</dd></div></dl>`, summary.DEXPayloads, summary.APKPayloads, summary.NativePayloads, recoveredConfigCount(summary), summary.RecoveredClasses, summary.RecoveredMethods, summary.DecodedStrings)
	if len(summary.Artifacts) > 0 {
		sb.WriteString(`<div class="recovery-table"><table><thead><tr><th>` + r.ui("Type") + `</th><th>` + r.ui("Bytes") + `</th><th>SHA-256</th><th>` + r.ui("Source") + `</th><th>` + r.ui("Recovery method") + `</th></tr></thead><tbody>`)
		for _, artifact := range summary.Artifacts {
			fmt.Fprintf(sb, `<tr><td>%s</td><td>%d</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>`, html.EscapeString(strings.ToUpper(artifact.Kind)), artifact.Size,
				html.EscapeString(artifact.SHA256), html.EscapeString(codeRecoverySource(artifact.Metadata["source_path"])), html.EscapeString(r.mdOpts.Language.reportLabel(artifact.Metadata["algorithm"])))
		}
		sb.WriteString(`</tbody></table></div>`)
		for _, artifact := range summary.Artifacts {
			if limit := codeRecoverySelectionLimit(r.mdOpts.Language, artifact); limit != "" {
				fmt.Fprintf(sb, `<p class="brief-limit"><code>%s</code>: %s</p>`, html.EscapeString(codeRecoverySource(artifact.Metadata["source_path"])), html.EscapeString(limit))
			}
		}
		indexed := indexRecoveredCodeFindings(findings)
		graphLinks := make(map[string]string)
		if r.result != nil && r.result.EvidenceGraph != nil {
			for _, node := range r.result.EvidenceGraph.Nodes {
				if id := node.Attributes["finding_id"]; node.Kind == "finding" && id != "" {
					graphLinks[id] = "#evidence-" + node.ID
				}
			}
		}
		lang := r.mdOpts.Language
		for _, artifact := range summary.Artifacts {
			file := recoveredCodeFile(artifact)
			items := indexed[file]
			if artifact.DEXAnalysis == nil && len(items.inside) == 0 && len(items.loaders) == 0 {
				continue
			}
			fmt.Fprintf(sb, `<details class="recovered-analysis"><summary><strong>%s</strong> <code>%s</code></summary>`, lang.pick("Analysis of the recovered file", "Анализ восстановленного файла"), html.EscapeString(file))
			if artifact.DEXAnalysis != nil {
				fmt.Fprintf(sb, `<p>%s</p>`, recoveredDEXCoverage(lang, artifact.DEXAnalysis))
			}
			r.buildRecoveredCodeFindings(sb, lang.pick("Findings in the recovered file", "Находки в восстановленном файле"), items.inside, graphLinks)
			r.buildRecoveredCodeFindings(sb, lang.pick("Loading by the host app", "Загрузка из приложения"), items.loaders, graphLinks)
			sb.WriteString(`</details>`)
		}
	}
	if len(summary.Issues) > 0 {
		sb.WriteString(`<ul>`)
		for _, issue := range summary.Issues {
			fmt.Fprintf(sb, `<li>%s: %s</li>`, html.EscapeString(codeRecoverySource(issue.Source)), r.mdOpts.Language.reportLabel(codeRecoveryReason(issue.Reason)))
		}
		sb.WriteString(`</ul>`)
	}
	if len(summary.KnownAssetArchives) > 0 {
		lang := r.mdOpts.Language
		sb.WriteString(`<p class="brief-limit">` + html.EscapeString(lang.pick("Known asset archives (classified by container magic, not media; not counted as unresolved recovery):", "Известные архивы ассетов (классифицированы по magic контейнера, а не по расширению; не считаются неразрешённым восстановлением):")) + `</p><ul>`)
		for _, archive := range summary.KnownAssetArchives {
			fmt.Fprintf(sb, `<li><code>%s</code>: %s</li>`, html.EscapeString(codeRecoverySource(archive.Path)), html.EscapeString(knownAssetArchiveDescription(lang, archive)))
		}
		sb.WriteString(`</ul>`)
	}
	if len(summary.UnresolvedComponents) > 0 {
		lang := r.mdOpts.Language
		fmt.Fprintf(sb, `<details class="recovered-analysis" id="unresolved-components"><summary><strong>%s</strong></summary><p>%s</p><ul>`,
			lang.pick(unresolvedComponentsTitleEN, unresolvedComponentsTitleRU), unresolvedComponentsScope(lang))
		for _, component := range summary.UnresolvedComponents {
			fmt.Fprintf(sb, `<li>%s · <code>%s</code> (<code>%s</code>)</li>`, html.EscapeString(unresolvedComponentKind(lang, component.Kind)),
				html.EscapeString(component.Class), unresolvedComponentLocation(component))
		}
		sb.WriteString(`</ul></details>`)
	}
	sb.WriteString(`</section>`)
}

func (r *HTMLReporter) buildRecoveredCodeFindings(sb htmlWriter, title string, items []TypedFindingView, graphLinks map[string]string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(sb, `<p><strong>%s</strong></p><ul>`, title)
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		// A legacy observation can be produced by more than one detector for the
		// same recovered source line.  Keep one visible row per finding/location;
		// the complete raw records remain available in analysis.json.
		key := strings.Join([]string{item.RuleID, item.Title, item.Severity, item.File, strconv.Itoa(item.Line)}, "\x00")
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		fmt.Fprintf(sb, `<li>%s · %s `, html.EscapeString(r.mdOpts.Language.reportLabel(item.Title)),
			html.EscapeString(r.mdOpts.Language.findingSeverityLabel(item.Severity)))
		location := html.EscapeString(recoveredCodeLocation(item))
		if target := graphLinks[item.ID]; target != "" {
			fmt.Fprintf(sb, `<a href="%s"><code>%s</code></a>`, html.EscapeString(target), location)
		} else {
			fmt.Fprintf(sb, `<code>%s</code>`, location)
		}
		sb.WriteString(`</li>`)
	}
	sb.WriteString(`</ul>`)
}
