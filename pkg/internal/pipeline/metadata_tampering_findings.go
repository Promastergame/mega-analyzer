package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func typedMetadataTamperingArtifact(artifact types.ArtifactFinding) (finding.Finding, bool) {
	var rule, title, limitation string
	switch {
	case strings.HasPrefix(artifact.Reason, "[SPOOFED_SBOM_METADATA]"):
		rule, title = "sbom.spoofed_metadata", "Invalid dependency metadata rejected"
		limitation = "Rejected files are malformed or exceed dependency-metadata limits. They were excluded from the dependency inventory; this does not establish malicious intent or execution."
	case strings.HasPrefix(artifact.Reason, "[ARCHIVE_LONG_ENTRY_NAMES]"):
		rule, title = "archive.long_entry_names", "Unusually long ZIP entry names"
		limitation = "Very long ZIP names can obstruct tools, but long names alone do not establish malicious intent. Safe entries remain subject to normal extraction and integrity checks."
	case strings.HasPrefix(artifact.Reason, "SBOM inventory:"):
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: "sbom.inventory", Detector: "sbom", Kind: finding.KindInventory,
			Category: "inventory", Title: "Dependency inventory", Description: artifact.Reason,
			Severity: "info", Confidence: 0.95, EvidenceType: "dependency_metadata",
			Evidence: artifact.Payload, Location: finding.Location{File: artifact.Path},
		})
		return item, true
	default:
		return finding.Finding{}, false
	}
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: rule, Detector: "archive_metadata", Kind: finding.KindMalware,
		Category: string(types.CategoryAntiAnalysis), Title: title, Description: artifact.Reason,
		Severity: artifact.Severity.String(), Confidence: 0.85, EvidenceType: "archive_metadata",
		Evidence: artifact.Payload, Location: finding.Location{File: artifact.Path},
	})
	item.Explanation = &finding.Explanation{Status: "heuristic", Summary: artifact.Reason, Limitations: []string{limitation}}
	return item, true
}
