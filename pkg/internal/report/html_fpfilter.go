package report

import (
	"fmt"
	"html"

	"mega-analyzer/pkg/internal/types"
)

// ═══════════════════════════════════════════════════════════════════════════════
// NEW SECTION: FP Filter Layer
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildFPFilterSection(sb htmlWriter, view HTMLReportView) {
	if r.result.FPFilterResults == nil {
		return
	}

	fp := r.result.FPFilterResults
	covered := newAccessibilityCompositeCoverage(r.result)
	filterRows := func(items []types.ClassifiedFinding) []filterLogRow {
		return covered.filterLogRows(r.result, nativeFilterLogRows(items))
	}
	appIndicators := fp.Stats.ConfirmedAppRisks
	observations := fp.Stats.Observations
	if fp.Stats.TotalFindings > 0 || len(fp.ClassifiedFindings) > 0 || len(fp.SuppressedFindings) > 0 {
		appIndicators = 0
		for _, row := range filterRows(fp.ClassifiedFindings) {
			cf := boundedPresentation(row.finding)
			if cf.Original != nil && cf.SDKInfo == nil {
				appIndicators++
			}
		}
	}
	if len(fp.ClassifiedFindings)+len(fp.SuppressedFindings) > 0 {
		observations = 0
		for _, items := range [][]types.ClassifiedFinding{fp.ClassifiedFindings, fp.SuppressedFindings} {
			for _, row := range filterRows(items) {
				if row.finding.Verdict == types.VerdictObservation {
					observations++
				}
			}
		}
	}
	sb.WriteString(`<section class="section" id="fp-filter">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Finding filters")+`</span></h2>`, icon("filter")))
	sb.WriteString(`<p class="section-desc">` + r.ui("The filter counts scan records and groups equivalent native string observations across ABIs.") + `</p>`)

	// Stats Row
	sb.WriteString(`<div class="fp-stats-grid">`)
	statsCards := []struct{ label, value, class string }{
		{r.ui("Scanned"), fmt.Sprintf("%d", fp.Stats.TotalFindings), ""},
		{r.ui("Threats and vulnerabilities"), fmt.Sprintf("%d", canonicalActionableCount(r.result)), "danger"},
		{r.ui("Application indicators"), fmt.Sprintf("%d", appIndicators), ""},
		{r.ui("Indicators in SDK"), fmt.Sprintf("%d", fp.Stats.ConfirmedSDKRisks), "warning"},
		{r.ui("Observations"), fmt.Sprintf("%d", observations), ""},
		{r.ui("Needs review"), fmt.Sprintf("%d", fp.Stats.NeedsContext), "accent"},
		{r.ui("Review in SDK"), fmt.Sprintf("%d", fp.Stats.SDKInteresting), "accent"},
		{r.ui("Filtered in SDK"), fmt.Sprintf("%d", fp.Stats.SuppressedSDKNoise), "success"},
		{r.ui("Filtered out"), fmt.Sprintf("%d", fp.Stats.GenericNoiseSuppressed), "success"},
	}

	for _, sc := range statsCards {
		sb.WriteString(fmt.Sprintf(`<div class="fp-stat-card %s">`, sc.class))
		sb.WriteString(fmt.Sprintf(`<div class="fp-stat-val">%s</div>`, sc.value))
		sb.WriteString(fmt.Sprintf(`<div class="fp-stat-label">%s</div>`, sc.label))
		sb.WriteString(`</div>`)
	}
	sb.WriteString(`</div>`)

	// Suppressed Findings Details (Collapsible)
	if len(fp.SuppressedFindings) > 0 {
		rows := filterRows(fp.SuppressedFindings)
		sb.WriteString(`<details class="fp-suppressed-details">`)
		sb.WriteString(fmt.Sprintf(`<summary>`+r.ui("Filter log (%d)")+`</summary>`, len(rows)))
		sb.WriteString(`<div class="fp-log-content">`)

		for _, row := range rows {
			cf := row.finding
			sb.WriteString(`<div class="fp-log-item">`)
			sb.WriteString(fmt.Sprintf(`<span class="fp-log-cat">%s</span>`, html.EscapeString(string(cf.Original.Category))))
			sb.WriteString(fmt.Sprintf(`<span class="fp-log-pat"><code>%s</code></span>`, html.EscapeString(explanationPreview(row.pattern))))
			sb.WriteString(fmt.Sprintf(`<span class="fp-log-reason">%s</span>`, html.EscapeString(r.mdOpts.Language.reportLabel(cf.SuppressionReason))))
			if cf.SDKInfo != nil {
				sb.WriteString(fmt.Sprintf(`<span class="fp-log-sdk">SDK: %s</span>`, html.EscapeString(cf.SDKInfo.Name)))
			}
			sb.WriteString(`</div>`)
		}

		if len(fp.SuppressedFindings) < fp.Stats.SuppressedSDKNoise+fp.Stats.GenericNoiseSuppressed {
			sb.WriteString(`<div class="fp-log-item fp-log-more">` + r.ui("Showing part of the log") + `</div>`)
		}
		sb.WriteString(`</div></details>`)
	}

	sb.WriteString(`</section>`)
}
