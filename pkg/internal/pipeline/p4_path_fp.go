package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// dataflowPathTraversalCategory is the summary-engine category name
// (dataflow/models.go:124-134).
const dataflowPathTraversalCategory = "path_traversal"

func isActionableZipSlip(match types.Match) bool {
	if match.Category != types.CategoryZipSlip {
		return false
	}
	item := typedFindingFromMatch(match, "")
	return item.Kind == finding.KindVulnerability && item.Severity != "info"
}

// A more specific archive finding can replace only the same zip-entry flow.
// Another method in the file, or an INFO-only review candidate, cannot hide
// an independent source-to-write path from the typed findings and scoring.
func (p *Pipeline) zipSlipCoversDataFlow(flow types.DataFlowFinding) bool {
	if p == nil || p.result == nil || flow.Category != dataflowPathTraversalCategory ||
		!strings.Contains(flow.Source, "Ljava/util/zip/") {
		return false
	}
	covers := func(match types.Match) bool {
		if !isActionableZipSlip(match) || match.File != flow.Location.File {
			return false
		}
		method := firstNonEmpty(match.MethodName, match.Method)
		return method != "" && (method == flow.Location.Method ||
			strings.Contains(flow.Location.Method, "->"+method+"("))
	}
	if file := p.result.Files[flow.Location.File]; file != nil {
		for _, match := range file.Matches {
			if covers(match) {
				return true
			}
		}
	}
	for _, match := range p.result.RuleMatches {
		if covers(match) {
			return true
		}
	}
	return false
}
