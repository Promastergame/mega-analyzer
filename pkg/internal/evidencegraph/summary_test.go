package evidencegraph

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestComponentObservationAndItsEvidenceAreSeparateRoles(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	for _, name := range []string{"app.One", "app.Two"} {
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: "legacy.exported_component", Kind: finding.KindInventory,
			Title: "Exported component declaration", Severity: "info", EvidenceType: "manifest_component",
			Evidence: name, Location: finding.Location{File: "AndroidManifest.xml", Class: name, Line: 10},
		})
		r.Findings = append(r.Findings, item)
	}
	r.Findings = append(r.Findings, finding.FromLegacy(finding.LegacyInput{
		RuleID: "loader", Kind: finding.KindMalware, Title: "Loading code", Severity: "high",
		Evidence: "DexClassLoader", Location: finding.Location{File: "Loader.smali"},
	}))
	graph := Build(r)
	summary := Summarize(graph)
	if summary.FindingRecords != 3 || summary.InventoryObservations != 2 || summary.ActionableFindings != 1 || summary.ComponentDeclarations != 2 || summary.EvidenceRecords != 3 {
		t.Fatalf("evidence nodes inflated finding/component counts: %+v", summary)
	}
	owners := map[string]bool{}
	for _, node := range graph.Nodes {
		if node.Kind != "finding_evidence" || node.Label != "manifest_component" {
			continue
		}
		owner := node.Attributes["owner"]
		if owner == "" || owners[owner] {
			t.Fatal("component evidence lost its distinct owner")
		}
		owners[owner] = true
		found := false
		for _, edge := range graph.Edges {
			found = found || edge.From == owner && edge.To == node.ID && edge.Relation == "backed_by"
		}
		if !found {
			t.Fatal("component evidence no longer backs its finding record")
		}
	}
}

func TestGraphModelPredictionIsDiagnosticInsteadOfCorroboration(t *testing.T) {
	graph := Build(&types.AnalysisResult{GNNFindings: []types.GNNFinding{{Method: "checkPermissions", FilePath: "MobInfo.smali", VulnClass: "repack-marker", Confidence: .88}}})
	for _, node := range graph.Nodes {
		if node.Kind == "gnn" && node.Attributes["model_role"] != "diagnostic_prediction" {
			t.Fatal("model record presented as a vulnerability cross-check")
		}
	}
	for _, edge := range graph.Edges {
		if edge.Relation == "supports" {
			t.Fatal("unattached prediction supports an independent finding")
		}
	}
	if summary := Summarize(graph); summary.FindingRecords != 0 || summary.ActionableFindings != 0 {
		t.Fatalf("prediction became a canonical finding: %+v", summary)
	}
}

func TestOldGraphWithoutFindingKindsIsNotAssumedActionable(t *testing.T) {
	graph := &types.EvidenceGraph{Nodes: []types.EvidenceNode{{Kind: "finding", Attributes: map[string]string{"severity": "high"}}}}
	if summary := Summarize(graph); summary.UnclassifiedFindings != 1 || summary.ActionableFindings != 0 {
		t.Fatalf("legacy graph severity guessed actionability: %+v", summary)
	}
}
