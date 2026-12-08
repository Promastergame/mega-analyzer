package evidencegraph

import (
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// Summary separates analysis records from their saved evidence and provenance.
// A finding backed by an evidence node is one record, not two incidents.
type Summary struct {
	FindingRecords        int
	ActionableFindings    int
	InventoryObservations int
	HardeningObservations int
	UnclassifiedFindings  int
	EvidenceRecords       int
	ProvenanceRecords     int
	ComponentDeclarations int
}

func Summarize(graph *types.EvidenceGraph) Summary {
	var summary Summary
	if graph == nil {
		return summary
	}
	components := map[string]bool{}
	for _, node := range graph.Nodes {
		switch node.Kind {
		case "finding":
			summary.FindingRecords++
			switch node.Attributes["finding_kind"] {
			case "malware", "vulnerability":
				summary.ActionableFindings++
			case "inventory":
				summary.InventoryObservations++
			case "hardening":
				summary.HardeningObservations++
			default:
				summary.UnclassifiedFindings++
			}
		case "finding_evidence":
			summary.EvidenceRecords++
			if node.Label == "manifest_component" {
				component := strings.TrimSpace(node.Attributes["snippet"])
				if component != "" {
					components[cleanPath(node.Path)+"\x00"+component] = true
				}
			}
		case "provenance":
			summary.ProvenanceRecords++
		}
	}
	summary.ComponentDeclarations = len(components)
	return summary
}
