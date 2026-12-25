package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"mega-analyzer/pkg/internal/types"
)

// writeOnlineProbeSidecar persists the full live probe payload (bounded by
// the probe's 64 KiB read cap) to online/firebase_probe.json in the output
// directory. Reports render only previews of it.
func (a *App) writeOnlineProbeSidecar(result *types.AnalysisResult, outputDir string) {
	if result == nil || result.OnlineProbe == nil {
		return
	}
	dir := filepath.Join(outputDir, "online")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		a.output.Warning("Failed to create online probe sidecar dir: %v", err)
		return
	}
	data, err := json.MarshalIndent(result.OnlineProbe, "", "  ")
	if err != nil {
		a.output.Warning("Failed to encode online probe sidecar: %v", err)
		return
	}
	if err := os.WriteFile(filepath.Join(dir, "firebase_probe.json"), append(data, '\n'), 0o644); err != nil {
		a.output.Warning("Failed to write online probe sidecar: %v", err)
	}
}
