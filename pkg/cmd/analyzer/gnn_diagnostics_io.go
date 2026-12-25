package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"mega-analyzer/pkg/internal/types"
)

func writeGNNDiagnosticsReport(dir string, result *types.AnalysisResult) error {
	if result.GNNDiagnostics == nil {
		return nil
	}
	b, err := json.MarshalIndent(result.GNNDiagnostics, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "GNN_DIAGNOSTICS.json"), append(b, '\n'), 0600)
}
