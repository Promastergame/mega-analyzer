package main

import (
	"path/filepath"

	"mega-analyzer/pkg/internal/attackchain"
	"mega-analyzer/pkg/internal/correlation"
	"mega-analyzer/pkg/internal/types"
)

// Called after the final typed-finding refresh, including on report regeneration.
// HTML, JSON and the CLI all read the same persisted chain-template result.
func (a *App) refreshStaticCorrelation(result *types.AnalysisResult, outputDir string) {
	if result == nil {
		return
	}
	summary := types.SummarizeAttackChains(result)
	if summary.Status == "pending" || summary.Status == "complete" {
		engine := correlation.NewEngine(attackchain.DefaultChains())
		correlated := engine.Run(correlation.Input{Static: result, SessionID: filepath.Base(result.TargetDir)})
		summary.Status = "complete"
		summary.CorrelatedFindings, summary.AttackChains = correlated.Stats.TotalFindings, correlated.Stats.TotalChains
		if _, _, err := correlation.WriteReports(correlated, filepath.Join(outputDir, "correlation")); err != nil {
			a.output.Warning("Static correlation report write failed: %v", err)
		}
	}
	result.AttackChainSummary = &summary
	if summary.Status == "complete" {
		if summary.ReachabilityAssessed {
			a.output.Info("Static analysis: %d correlated findings; %d attack chains; %d findings reachable from static entry points", summary.CorrelatedFindings, summary.AttackChains, summary.ReachableFindings)
		} else {
			a.output.Info("Static analysis: %d correlated findings; %d attack chains; static reachability not assessed", summary.CorrelatedFindings, summary.AttackChains)
		}
	} else if summary.ReachabilityAssessed {
		a.output.Info("Static analysis: %d findings reachable from static entry points; attack-chain correlation %s", summary.ReachableFindings, summary.Status)
	}
}
