package types

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
)

func TestAttackChainSummarySeparatesReachableFindingsFromChains(t *testing.T) {
	result := NewAnalysisResult("")
	result.AttackChainSummary = &AttackChainSummary{Status: "complete", AttackChains: 0, ReachableFindings: 99}
	result.Findings = []finding.Finding{
		{Reachability: &finding.Reachability{Status: "reachable_static", Path: []string{"entry", "operation"}}},
		{Reachability: &finding.Reachability{Status: "no_static_path"}}, {},
	}
	got := SummarizeAttackChains(result)
	if got.AttackChains != 0 || got.ReachableFindings != 1 || !got.ReachabilityAssessed {
		t.Fatalf("reachability was mistaken for an attack chain or stale count survived: %+v", got)
	}
	result.Findings = nil
	got = SummarizeAttackChains(result)
	if got.ReachableFindings != 0 || got.ReachabilityAssessed {
		t.Fatalf("removed findings or their coverage were retained: %+v", got)
	}
	if got := SummarizeAttackChains(nil); got.Status != "not_run" || got.ReachabilityAssessed {
		t.Fatalf("missing engine run was called zero detected chains: %+v", got)
	}
}
