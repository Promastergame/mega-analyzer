package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/manifestaudit"
	"mega-analyzer/pkg/internal/types"
)

func (d *VulnManifestDetector) bridgeManifestEntryDetails(report *manifestaudit.Report, supp *manifestBridgeSupplements, ctx *FileDetectContext, analysis *types.FileAnalysis) {
	for _, link := range report.DeepLinks {
		link.File = analysis.Path
		link.Line = supp.dataLine(ctx, link.Scheme, link.Component)
		analysis.ManifestDeepLinks = append(analysis.ManifestDeepLinks, link)
	}
	for _, issue := range report.Issues {
		if issue.ID != "manifest.secret_dialer_code" {
			continue
		}
		loc := finding.Location{File: analysis.Path, Line: supp.componentLine(ctx, issue.Component), Class: issue.Component}
		match := newMatch(types.CategoryManifestCapability, analysis.Path, loc.Line, issue.Description, strings.ReplaceAll(issue.Payload, "\n", ", "), false)
		match.ClassName, match.Severity, match.Score = issue.Component, types.SeverityMedium, 5
		match.Confidence, match.EvidenceType = "high", "manifest_secret_dialer_code"
		match.Metadata = map[string]string{"rule_id": issue.ID, "finding_kind": "malware", "title": issue.Title, "detector": "manifest_entry_details", "dialer_codes": issue.Payload}
		match.Evidence = []finding.Evidence{finding.NewEvidence("manifest_secret_dialer_code", "Declared dialer sequence", issue.Payload, loc)}
		match.Explanation = &finding.Explanation{Status: "heuristic", Summary: issue.Description,
			Limitations: []string{"The manifest declaration does not establish malicious intent, handler execution, runtime delivery or whether a dialer accepts this sequence."},
			NextChecks:  []string{"Inspect the receiver implementation and the actions it enables."}}
		analysis.Matches = append(analysis.Matches, match)
	}
}
