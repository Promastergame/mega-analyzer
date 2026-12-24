package main

import (
	"bytes"
	"encoding/json"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/correlation"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

func TestStaticCorrelationAndHTMLShareCountsAfterLateEvidence(t *testing.T) {
	var log bytes.Buffer
	app := &App{output: NewOutputWithWriter(NoColorTheme(), false, &log)}
	result := types.NewAnalysisResult("fixture.apk")
	result.Files["Entry.smali"] = &types.FileAnalysis{Path: "Entry.smali", IsAppCode: true}
	result.AttackChainSummary = &types.AttackChainSummary{Status: "pending"}
	result.Findings = []finding.Finding{{ID: "one", RuleID: "fixture.operation", Title: "Operation", Kind: finding.KindMalware, Severity: "medium",
		Reachability: &finding.Reachability{Status: "reachable_static", Path: []string{"Entry->onCreate", "Entry->operation"}}}}
	out := testutil.TempDir(t)
	app.refreshStaticCorrelation(result, out)
	if result.AttackChainSummary.AttackChains != 0 || result.AttackChainSummary.ReachableFindings != 1 {
		t.Fatalf("a reachable operation without a chain template became a chain: %+v", result.AttackChainSummary)
	}
	if !strings.Contains(log.String(), "0 attack chains; 1 findings reachable") {
		t.Fatalf("CLI concealed reachability while reporting chain count: %s", log.String())
	}
	markup := report.NewHTMLReporter(result).BuildHTML()
	for _, want := range []string{"Attack chains: 0", "Findings reachable from static entry points: 1", "reachability alone does not establish a chain"} {
		if !strings.Contains(markup, want) {
			t.Fatalf("HTML missing shared count or qualification %q", want)
		}
	}
	// A later analysis module contributes an actual IPC source-to-sink path.
	// Regenerating reports must update the same summary and the correlation file.
	result.DataFlows = []types.DataFlowFinding{{Source: "Intent.getStringExtra", Sink: "Runtime.exec", Severity: "high", Confidence: .9}}
	result.Findings = append(result.Findings, finding.Finding{ID: "two", RuleID: "fixture.late", Title: "Late flow", Kind: finding.KindVulnerability, Severity: "high",
		Reachability: &finding.Reachability{Status: "reachable_static", Path: []string{"Entry->onCreate", "Entry->sink"}}})
	log.Reset()
	app.refreshStaticCorrelation(result, out)
	if result.AttackChainSummary.AttackChains != 1 || result.AttackChainSummary.ReachableFindings != 2 || !strings.Contains(log.String(), "1 attack chains; 2 findings reachable") {
		t.Fatalf("late evidence left stale CLI counts: %+v; %s", result.AttackChainSummary, log.String())
	}
	data, err := os.ReadFile(filepath.Join(out, "correlation", "correlation_report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var correlated correlation.Result
	if err := json.Unmarshal(data, &correlated); err != nil || correlated.Stats.TotalChains != result.AttackChainSummary.AttackChains {
		t.Fatalf("saved correlation result disagrees with main summary: %+v; %v", correlated.Stats, err)
	}
	markup = report.NewHTMLReporter(result).BuildHTML()
	if !strings.Contains(markup, "Attack chains: 1") || !strings.Contains(markup, "Findings reachable from static entry points: 2") {
		t.Fatal("HTML kept the earlier correlation/reachability counters")
	}
	var exported bytes.Buffer
	if err := report.NewJSONReporter(result).GenerateStream(&exported); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Summary types.AttackChainSummary `json:"attack_chain_summary"`
	}
	if err := json.Unmarshal(exported.Bytes(), &decoded); err != nil || decoded.Summary != *result.AttackChainSummary {
		t.Fatalf("analysis.json summary differs from CLI/HTML: %+v; %v", decoded.Summary, err)
	}
}

func TestStaticCorrelationDisabledDoesNotReportZeroDetectedChains(t *testing.T) {
	var log bytes.Buffer
	app := &App{output: NewOutputWithWriter(NoColorTheme(), false, &log)}
	result := types.NewAnalysisResult("")
	result.AttackChainSummary = &types.AttackChainSummary{Status: "disabled"}
	result.StaticReachability = &types.StaticReachability{}
	app.refreshStaticCorrelation(result, testutil.TempDir(t))
	if !strings.Contains(log.String(), "attack-chain correlation disabled") || strings.Contains(log.String(), "0 attack chains") {
		t.Fatalf("a disabled module masqueraded as zero detections: %s", log.String())
	}
	markup := report.NewHTMLReporter(result).BuildHTML()
	if !strings.Contains(markup, "Attack-chain correlation: not run.") || strings.Contains(markup, "Attack chains: 0") {
		t.Fatal("HTML called disabled correlation a completed run with zero chains")
	}
}
