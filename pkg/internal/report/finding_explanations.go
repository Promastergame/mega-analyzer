package report

import (
	"encoding/hex"
	"fmt"
	"html"
	"strings"
	"unicode"
	"unicode/utf8"

	"mega-analyzer/pkg/internal/finding"
)

func explanationPreview(text string) string {
	unsafeBytes := 0
	for at := 0; at < len(text); {
		r, size := utf8.DecodeRuneInString(text[at:])
		if r == utf8.RuneError && size == 1 || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || r == 0x7f {
			unsafeBytes += size
		}
		at += size
	}
	// Sparse malformed bytes in a clipped/obfuscated string literal do not
	// make the surrounding source code binary. Escape those bytes for display
	// while retaining the untouched original evidence in the finding.
	if unsafeBytes > max(2, len(text)/50) {
		const byteLimit = 96
		preview := fmt.Sprintf("Binary evidence (%d bytes), hexadecimal preview:\n%s", len(text), hex.Dump([]byte(text[:min(len(text), byteLimit)])))
		if len(text) > byteLimit {
			preview += "[preview shortened; inspect the original artifact for complete bytes]"
		}
		return preview
	}
	if unsafeBytes > 0 {
		var escaped strings.Builder
		for at := 0; at < len(text); {
			r, size := utf8.DecodeRuneInString(text[at:])
			if r == utf8.RuneError && size == 1 || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || r == 0x7f {
				fmt.Fprintf(&escaped, "\\x%02x", text[at])
			} else {
				escaped.WriteString(text[at : at+size])
			}
			at += size
		}
		text = escaped.String()
	}
	text = compactReportPathTokens(text)
	const limit = reportEvidenceBytes
	if len(text) <= limit {
		return text
	}
	const notice = "\n[preview shortened; complete evidence in the JSON export (-json-export=full)]"
	n := limit - len(notice)
	for n > 0 && !utf8.RuneStart(text[n]) {
		n--
	}
	return text[:n] + notice
}

func (r *HTMLReporter) buildFindingExplanations(sb htmlWriter, items []TypedFindingView) {
	r.buildFindingExplanationsWithReviews(sb, items, r.findingReviews(items))
}

func (r *HTMLReporter) buildFindingExplanationsWithReviews(sb htmlWriter, items []TypedFindingView, reviews findingReviewIndex) {
	if len(items) == 0 && (r.result == nil || r.result.DecisionAI == nil && r.result.SourceEvidence == nil && r.result.GNNDiagnostics == nil && r.result.AttackChainSummary == nil) {
		return
	}
	sb.WriteString(`<section class="section" id="finding-explanations"><h2 class="section-title">` + r.ui("Finding details") + `</h2><p class="section-desc">` + r.ui("Expand a finding to inspect the code, detection conditions and evidence.") + `</p>`)
	sb.WriteString(`<style>#finding-explanations .detail-card{margin:.75rem 0;padding:1rem;border:1px solid var(--border-default);border-radius:var(--radius-md);overflow-wrap:anywhere}#finding-explanations summary{cursor:pointer;line-height:1.6}#finding-explanations pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:28rem;overflow:auto}#finding-explanations p,#finding-explanations ul{margin:.75rem 0}</style>`)
	sb.WriteString(`<style>#finding-explanations .finding-review{border-top:1px solid var(--border-default);margin-top:1rem;padding-top:.75rem}#finding-explanations .analysis-coverage{margin:1rem 0;padding:.75rem 1rem;border:1px solid var(--border-default);border-radius:var(--radius-md)}#finding-explanations .review-origin{font-size:.85rem;color:var(--text-secondary);font-weight:600}#finding-explanations .review-item{padding:.5rem 0;overflow-wrap:anywhere}</style>`)
	r.buildFindingCoverage(sb, reviews)
	r.buildAttackChainSummary(sb)
	risks, observations := splitTypedFindings(items)
	r.buildFindingExplanationRows(sb, risks, reviews)
	if len(observations) > 0 {
		fmt.Fprintf(sb, `<details id="finding-observations"><summary>`+r.ui("Capabilities and protections (observations: %d)")+`</summary><p>`+r.ui("Permissions, API calls and protection checks are listed here. These observations do not contribute to either score.")+`</p>`, len(observations))
		r.buildFindingExplanationRows(sb, observations, reviews)
		sb.WriteString(`</details>`)
	}
	sb.WriteString(`</section>`)
}

func (r *HTMLReporter) buildFindingExplanationRows(sb htmlWriter, items []TypedFindingView, reviews findingReviewIndex) {
	for i, item := range items {
		if i >= 200 {
			sb.WriteString(`<p>` + r.ui("Remaining findings and their sources are in the JSON export (-json-export=full).") + `</p>`)
			break
		}
		item = boundedPresentation(item)
		seen := reportTextSet{}
		fmt.Fprintf(sb, `<details class="detail-card" data-finding-id="%s"><summary>`, html.EscapeString(item.ID))
		fmt.Fprintf(sb, "<strong>%s · %s</strong> <code>%s</code></summary>", html.EscapeString(r.mdOpts.Language.findingSeverityLabel(item.Severity)), html.EscapeString(r.mdOpts.Language.reportLabel(item.Title)), html.EscapeString(item.RuleID))
		if len(item.ABIs) > 0 {
			fmt.Fprintf(sb, "<p><code>%s</code></p>", html.EscapeString(item.File))
		}
		if len(item.SupportingFindings) > 0 {
			fmt.Fprintf(sb, `<p>%s: <code>%s</code></p>`, r.ui("Also matched"), html.EscapeString(strings.Join(item.SupportingFindings, ", ")))
		}
		if item.Reachability != nil {
			label := r.mdOpts.Language.pick("Reachable from entry (static)", "Достижим от точки входа (статика)")
			if item.Reachability.Status != "reachable_static" {
				label = r.mdOpts.Language.pick("No static path found", "Статический путь не найден")
			}
			fmt.Fprintf(sb, `<p class="reachability-status"><strong>%s</strong></p>`, label)
			if len(item.Reachability.Path) > 0 {
				fmt.Fprintf(sb, `<pre>%s</pre>`, html.EscapeString(strings.Join(item.Reachability.Path, "\n → ")))
			}
		}
		if ex := item.Explanation; ex != nil {
			fmt.Fprintf(sb, "<p><strong>"+r.ui("Status · %s")+"</strong></p>", html.EscapeString(r.mdOpts.Language.reportLabel(ex.Status)))
		}
		for _, text := range findingDetailParagraphs(item) {
			text = explanationPreview(r.mdOpts.Language.reportLabel(text))
			if seen.add(text) {
				fmt.Fprintf(sb, "<p>%s</p>", html.EscapeString(text))
			}
		}
		if ex := item.Explanation; ex != nil {
			for _, list := range []struct {
				name   string
				values []string
			}{{r.ui("Detection conditions"), ex.Conditions}, {r.ui("Limitations"), ex.Limitations}, {r.ui("What to check"), ex.NextChecks}} {
				if len(list.values) == 0 {
					continue
				}
				var values []string
				for _, value := range list.values {
					value = explanationPreview(r.mdOpts.Language.reportLabel(value))
					if seen.add(value) {
						values = append(values, value)
					}
				}
				if len(values) == 0 {
					continue
				}
				fmt.Fprintf(sb, "<p><strong>%s</strong></p><ul>", list.name)
				for _, value := range values {
					fmt.Fprintf(sb, "<li>%s</li>", html.EscapeString(value))
				}
				sb.WriteString(`</ul>`)
			}
		}
		locations := map[string]bool{}
		for j, evidence := range item.EvidenceItems {
			if j >= 16 {
				sb.WriteString(`<p>` + r.ui("Full evidence is in the JSON export (-json-export=full).") + `</p>`)
				break
			}
			location := reportEvidenceLocation(evidence)
			description, snippet := uniqueReportEvidence(evidence, seen, r.mdOpts.Language.reportLabel)
			if description == "" && snippet == "" {
				if location != "" && !locations[location] {
					fmt.Fprintf(sb, `<p class="evidence-location"><code>%s</code></p>`, html.EscapeString(location))
					locations[location] = true
				}
				continue
			}
			locations[location] = true
			fmt.Fprintf(sb, `<details class="evidence-detail"><summary>%s`, r.mdOpts.Language.pick("Evidence", "Доказательства"))
			if location != "" {
				fmt.Fprintf(sb, ` · <code>%s</code>`, html.EscapeString(location))
			}
			sb.WriteString(`</summary>`)
			if description != "" {
				fmt.Fprintf(sb, "<p>%s</p>", html.EscapeString(description))
			}
			if snippet != "" {
				fmt.Fprintf(sb, "<pre><code>%s</code></pre>", html.EscapeString(snippet))
			}
			sb.WriteString(`</details>`)
		}
		r.buildFindingReviews(sb, reviews.items[findingReviewKey(item)])
		sb.WriteString(`</details>`)
	}
}

func (r *MarkdownRenderer) renderFindingExplanations(items []TypedFindingView) {
	if len(items) == 0 {
		return
	}
	r.sb.WriteString("## Finding explanations\n\nOpen a finding to inspect what matched and what still requires checking. Full evidence is retained in the JSON export (-json-export=full).\n\n")
	risks, observations := splitTypedFindings(items)
	r.renderFindingExplanationRows(risks)
	if len(observations) > 0 {
		fmt.Fprintf(r.sb, "<details>\n<summary>Capabilities and protections (%d observations)</summary>\n\n", len(observations))
		r.renderFindingExplanationRows(observations)
		r.sb.WriteString("</details>\n\n")
	}
}

func (r *MarkdownRenderer) renderFindingExplanationRows(items []TypedFindingView) {
	for i, item := range items {
		if i >= 200 {
			break
		}
		item = boundedPresentation(item)
		seen := reportTextSet{}
		fmt.Fprintf(r.sb, "<details>\n<summary>%s · %s</summary>\n\n", html.EscapeString(strings.ToUpper(item.Severity)), html.EscapeString(r.opts.Language.reportLabel(item.Title)))
		fmt.Fprintf(r.sb, "Rule: `%s`\n\n", mdCell(item.RuleID))
		if len(item.ABIs) > 0 {
			fmt.Fprintf(r.sb, "Library: `%s`\n\n", mdCell(item.File))
		}
		if ex := item.Explanation; ex != nil {
			fmt.Fprintf(r.sb, "Assessment: **%s**\n\n", mdCell(ex.Status))
		}
		for _, text := range findingDetailParagraphs(item) {
			text = explanationPreview(r.opts.Language.reportLabel(text))
			if seen.add(text) {
				fmt.Fprintf(r.sb, "%s\n\n", html.EscapeString(text))
			}
		}
		if ex := item.Explanation; ex != nil {
			for _, list := range []struct {
				name   string
				values []string
			}{{"Matched conditions", ex.Conditions}, {"Limits", ex.Limitations}, {"Next checks", ex.NextChecks}} {
				if len(list.values) == 0 {
					continue
				}
				var values []string
				for _, value := range list.values {
					value = explanationPreview(r.opts.Language.reportLabel(value))
					if seen.add(value) {
						values = append(values, value)
					}
				}
				if len(values) == 0 {
					continue
				}
				fmt.Fprintf(r.sb, "**%s**\n\n", list.name)
				for _, value := range values {
					fmt.Fprintf(r.sb, "- %s\n", html.EscapeString(value))
				}
				r.sb.WriteString("\n")
			}
		}
		locations := map[string]bool{}
		for j, evidence := range item.EvidenceItems {
			if j >= 16 {
				break
			}
			location := reportEvidenceLocation(evidence)
			description, snippet := uniqueReportEvidence(evidence, seen, r.opts.Language.reportLabel)
			if description == "" && snippet == "" {
				if location != "" && !locations[location] {
					fmt.Fprintf(r.sb, "`%s`\n\n", mdCell(location))
					locations[location] = true
				}
				continue
			}
			locations[location] = true
			fmt.Fprintf(r.sb, "<details>\n<summary>Evidence · %s</summary>\n\n", html.EscapeString(location))
			if description != "" {
				fmt.Fprintf(r.sb, "%s\n\n", html.EscapeString(description))
			}
			if snippet != "" {
				fmt.Fprintf(r.sb, "<pre>%s</pre>\n\n", html.EscapeString(snippet))
			}
			r.sb.WriteString("</details>\n\n")
		}
		r.sb.WriteString("</details>\n\n")
	}
}

type reportTextSet map[string]bool

func (seen reportTextSet) add(text string) bool {
	key := strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	if key == "" || seen[key] {
		return false
	}
	seen[key] = true
	return true
}

func findingDetailParagraphs(item TypedFindingView) []string {
	paragraphs := []string{item.Description}
	if item.Explanation != nil {
		paragraphs = append(paragraphs, item.Explanation.Summary)
	}
	return paragraphs
}

func uniqueReportEvidence(evidence finding.Evidence, seen reportTextSet, label func(string) string) (string, string) {
	description := explanationPreview(label(evidence.Description))
	snippet := explanationPreview(evidence.Snippet)
	// A legacy artifact often repeats its whole reason as both the evidence
	// label and snippet. Show that text once, while retaining its location.
	if strings.TrimSpace(description) == strings.TrimSpace(snippet) {
		description = ""
	}
	if !seen.add(description) {
		description = ""
	}
	if !seen.add(snippet) {
		snippet = ""
	}
	return description, snippet
}

// Paths also occur inside prose and copied source descriptions. Compact an
// oversized path token before bounding the paragraph so its useful suffix and
// original length survive instead of producing a screenful of random bytes.
func compactReportPathTokens(text string) string {
	var out strings.Builder
	start, copied := 0, 0
	appendToken := func(end int) {
		token := text[start:end]
		if strings.ContainsAny(token, "/\\") && utf8.RuneCountInString(token) > reportNameCharacters {
			out.WriteString(text[copied:start])
			out.WriteString(reportNamePreview(token))
			copied = end
		}
	}
	for at, r := range text {
		if unicode.IsSpace(r) {
			appendToken(at)
			start = at + utf8.RuneLen(r)
		}
	}
	appendToken(len(text))
	if copied == 0 {
		return text
	}
	out.WriteString(text[copied:])
	return out.String()
}

func reportEvidenceLocation(evidence finding.Evidence) string {
	location := reportNamePreview(evidence.Location.File)
	if evidence.Location.Line > 0 {
		location += fmt.Sprintf(":%d", evidence.Location.Line)
	}
	return location
}
