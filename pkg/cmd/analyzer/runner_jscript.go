package main

import (
	"context"
	"time"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/types"
)

// A standalone WSH source has already been inspected by prepareBundle. Keep
// it out of the general APK/DEX pipeline, including its container recovery.
// Directory and mixed-bundle analyses retain their existing scope.
func (a *App) isSourceOnlyJScript() bool {
	return a != nil && a.bundleScan != nil && len(a.bundleScan.Files) == 1 && a.bundleScan.Files[0].Kind == "wsh_jscript"
}

func (a *App) runJScriptSourceAnalysis(ctx context.Context, cfg *config.Config, target string) (*types.AnalysisResult, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	a.output.Info("WSH/JScript source-only analysis: using static source observations")
	result := types.NewAnalysisResult(target)
	result.Run = coreRunMetadata(a.opts, cfg, result, nil)
	result.Run.CoreSettings["analysis_scope"] = "source_only"
	result.Run.CoreSettings["pipeline_enabled"] = false
	result.Run.CoreSettings["embedded_file_analysis"] = false
	for _, key := range []string{"entropy_analysis", "call_graph", "correlations", "deobfuscation", "data_flow"} {
		result.Run.CoreSettings[key] = false
	}
	result.Run.Limitations = append(result.Run.Limitations, "WSH/JScript scope is source-only static inspection. Embedded files are not extracted or analyzed; APK/DEX and machine-code pipelines do not run.")
	// Source findings are attached by the normal caller after this return.
	// A zero duration accurately records that the core pipeline did not run;
	// finalizeBundleSummary separately includes source scanning and export.
	return result, 0, nil
}
