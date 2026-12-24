package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Crack points are protection observations: they must not drive the
// Risk-by-category bars or the Overview evidence list, even when a
// merged duplicate presents them as vulnerability-kind findings.
func TestCrackPointExcludedFromOverviewRiskAndEvidence(t *testing.T) {
	res := &types.AnalysisResult{Findings: []finding.Finding{
		{
			RuleID: "artifact.high", Kind: finding.KindVulnerability, Category: "artifact",
			Title:    "Crack point [tamper]: checkSignature (confidence 0.95) — patch point",
			Severity: "high", Confidence: 0.9,
			Locations: []finding.Location{{File: "lib/arm64/libgpuimage-library.so"}},
		},
		{
			RuleID: "insecure_tls", Kind: finding.KindVulnerability, Category: "network",
			Title: "Cleartext traffic", Severity: "high", Confidence: 0.9,
			Locations: []finding.Location{{File: "AndroidManifest.xml"}},
		},
	}}
	b := &ViewBuilder{result: res}
	for _, item := range b.actionableFindings() {
		if item.Title == "Crack point [tamper]: checkSignature (confidence 0.95) — patch point" {
			t.Fatalf("crackpoint leaked into actionable findings: %+v", item)
		}
	}
	for _, row := range b.buildRiskByCategory() {
		if row.Category == "artifact" {
			t.Fatalf("crackpoint leaked into Risk by category as artifact row: %+v", row)
		}
	}
	for _, line := range b.extractKeyFindings() {
		if strings.Contains(strings.ToLower(line), "checksignature") {
			t.Fatalf("crackpoint leaked into Overview evidence: %s", line)
		}
	}

	// Plain-brief (Overview) sources must skip hardening/crackpoint
	// observations even at HIGH severity.
	sources := prioritizeBriefSources([]TypedFindingView{
		{Kind: "hardening", RuleID: "artifact.high", Title: "Crack point [tamper]: checkSignature (confidence 0.90)", Severity: "high",
			EvidenceItems: []finding.Evidence{{Location: finding.Location{File: "libgpuimage-library.so"}}}},
		{Kind: "malware", RuleID: "real.malware", Title: "Real malware signal", Severity: "high",
			EvidenceItems: []finding.Evidence{{Location: finding.Location{File: "classes.dex"}}}},
	}, nil, Language("en"))
	for _, s := range sources {
		if strings.Contains(s.Detail, "checkSignature") {
			t.Fatalf("crackpoint leaked into plain-brief sources: %+v", s)
		}
	}
}
