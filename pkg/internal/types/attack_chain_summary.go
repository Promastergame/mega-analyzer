package types

// AttackChainSummary keeps chain-template matches separate from call-graph
// reachability. A statically reachable finding is not itself an attack chain.
// The correlation engine owns AttackChains; the final typed findings own the
// ReachableFindings count.
type AttackChainSummary struct {
	Status               string `json:"status"` // pending | complete | disabled | not_run
	CorrelatedFindings   int    `json:"correlated_findings"`
	AttackChains         int    `json:"attack_chains"`
	ReachableFindings    int    `json:"reachable_findings"`
	ReachabilityAssessed bool   `json:"reachability_assessed"`
}

// SummarizeAttackChains is shared by CLI and report renderers. Recompute the
// reachability count from the current findings so late sidecars and refreshed
// findings never leave an earlier count in the presentation.
func SummarizeAttackChains(result *AnalysisResult) AttackChainSummary {
	summary := AttackChainSummary{Status: "not_run"}
	if result == nil {
		return summary
	}
	if result.AttackChainSummary != nil {
		summary = *result.AttackChainSummary
	}
	summary.ReachableFindings = 0
	summary.ReachabilityAssessed = result.StaticReachability != nil
	for _, item := range result.Findings {
		if item.Reachability == nil {
			continue
		}
		summary.ReachabilityAssessed = true
		if item.Reachability.Status == "reachable_static" {
			summary.ReachableFindings++
		}
	}
	return summary
}
