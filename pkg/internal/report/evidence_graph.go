package report

import (
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/evidencegraph"
	"mega-analyzer/pkg/internal/types"
)

func (r *HTMLReporter) evidenceNodeRole(node types.EvidenceNode) string {
	switch node.Kind {
	case "finding":
		switch node.Attributes["finding_kind"] {
		case "inventory":
			return r.ui("Observation")
		case "hardening":
			return r.ui("Protection indicator")
		case "malware", "vulnerability":
			return r.ui("Threat or vulnerability")
		default:
			return r.ui("Untyped finding")
		}
	case "finding_evidence":
		return r.ui("Raw data")
	case "provenance":
		return r.ui("Detection source")
	case "gnn":
		return r.ui("Model prediction")
	default:
		return r.mdOpts.Language.reportLabel(node.Kind)
	}
}

func (r *HTMLReporter) buildEvidenceGraphSection(sb htmlWriter, view HTMLReportView) {
	graph := view.Report.EvidenceGraph
	if graph == nil || len(graph.Nodes) == 0 {
		return
	}
	counts := make(map[string]int)
	labels := make(map[string]string, len(graph.Nodes))
	for _, node := range graph.Nodes {
		counts[node.Kind]++
		labels[node.ID] = node.Label
	}
	kinds := make([]string, 0, len(counts))
	for kind := range counts {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	summary := evidencegraph.Summarize(graph)
	sb.WriteString(`<section class="section" id="evidence-graph"><details class="evidence-graph-disclosure">`)
	fmt.Fprintf(sb, `<summary><h2 class="section-title">%s <span>`+r.ui("Evidence graph")+`</span></h2></summary>`, icon("binary-tree"))
	fmt.Fprintf(sb, `<p class="section-desc">`+r.ui("Graph records: %d. Relations: %d. Each finding links to its evidence and detector.")+`</p>`, len(graph.Nodes), len(graph.Edges))
	fmt.Fprintf(sb, `<div class="card"><div class="hotspot-meta"><span>`+r.ui("Threats and vulnerabilities: %d")+`</span><span>`+r.ui("Observations: %d")+`</span><span>`+r.ui("Protection indicators: %d")+`</span><span>`+r.ui("Evidence records: %d")+`</span><span>`+r.ui("Source records: %d")+`</span><span>`+r.ui("Component declarations: %d")+`</span></div>`, summary.ActionableFindings, summary.InventoryObservations, summary.HardeningObservations, summary.EvidenceRecords, summary.ProvenanceRecords, summary.ComponentDeclarations)
	if summary.UnclassifiedFindings > 0 {
		fmt.Fprintf(sb, `<p>`+r.ui("Untyped records: %d. Inspect the source evidence to assess these records.")+`</p>`, summary.UnclassifiedFindings)
	}
	sb.WriteString(`<details><summary>` + r.ui("Graph records by type") + `</summary><div class="hotspot-meta">`)
	for _, kind := range kinds {
		fmt.Fprintf(sb, `<span>%s: %d</span>`, html.EscapeString(r.mdOpts.Language.reportLabel(kind)), counts[kind])
	}
	sb.WriteString(`</div></details><input type="search" id="evidence-search" class="filter-input" placeholder="` + r.ui("Search by file, method or source") + `" oninput="filterEvidenceGraph(this.value)">`)
	sb.WriteString(`<div id="evidence-node-list" class="hotspots-list" style="margin-top:16px">`)
	for _, node := range graph.Nodes {
		role := r.evidenceNodeRole(node)
		search := strings.ToLower(strings.Join([]string{role, node.Kind, node.Label, r.mdOpts.Language.reportLabel(node.Label), node.Path, node.Method, node.Description}, " "))
		fmt.Fprintf(sb, `<details class="hotspot-card evidence-node" id="evidence-%s" data-search="%s"><summary><strong>%s</strong> <code>%s</code> %s</summary>`, html.EscapeString(node.ID), html.EscapeString(search), html.EscapeString(r.mdOpts.Language.reportLabel(node.Label)), html.EscapeString(role), html.EscapeString(node.Path))
		if node.Description != "" {
			fmt.Fprintf(sb, `<p>%s</p>`, html.EscapeString(node.Description))
		}
		if node.Method != "" {
			fmt.Fprintf(sb, `<p><strong>`+r.ui("Method")+`</strong> <code>%s</code></p>`, html.EscapeString(node.Method))
		}
		if owner := node.Attributes["owner"]; owner != "" && labels[owner] != "" {
			fmt.Fprintf(sb, `<p>`+r.ui("Linked finding")+` <a href="#evidence-%s">%s</a>.</p>`, html.EscapeString(owner), html.EscapeString(r.mdOpts.Language.reportLabel(labels[owner])))
		}
		fmt.Fprintf(sb, `<p><strong>`+r.ui("ID node")+`</strong> <code>%s</code></p></details>`, html.EscapeString(node.ID))
	}
	sb.WriteString(`</div></div></details>`)
	if data, err := json.Marshal(graph); err == nil {
		// encoding/json escapes HTML-significant bytes; the data block is inert.
		sb.WriteString(`<script type="application/json" id="evidence-graph-data">` + string(data) + `</script>`)
	}
	sb.WriteString(`<script>function filterEvidenceGraph(q){q=(q||'').toLowerCase();document.querySelectorAll('.evidence-node').forEach(function(n){n.style.display=!q||n.dataset.search.indexOf(q)>=0?'':'none';});}</script></section>`)
}
