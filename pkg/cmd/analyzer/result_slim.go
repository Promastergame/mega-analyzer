package main

import (
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

// releaseMethodBodies drops the parsed method bodies and instructions from
// the retained result once every detector has run. On a packed sample with
// ~180k methods they were most of the ~540 MB the result still held while
// reports were rendered, and every reporter allocation was marked against
// that live heap. Reports carry their own evidence (matches and typed
// findings quote the lines they matched). Preserve contextual URL roles before
// dropping the bodies so lure pages stay outside operational IOCs. The rest of a class stays: names,
// signatures, invokes, string constants, metrics.
//
// It must run after the last body reader: post-processing, the sidecar
// modules (APKiD attribution reads application method bodies),
// RefreshTypedFindings, GNN diagnostics and the DecisionAI source review.
// A caller that runs detectors again afterwards (-ml-ex refreshes the
// reports) must not call it.
func releaseMethodBodies(result *types.AnalysisResult, drop func(file *types.FileAnalysis) bool) {
	if result == nil {
		return
	}
	networkrefs.PreserveHostRoles(result)
	for _, file := range result.Files {
		if file == nil || file.SmaliClass == nil || (drop != nil && !drop(file)) {
			continue
		}
		networkrefs.MarkSmaliMetadataAddresses(file.SmaliClass)
		methods := file.SmaliClass.Methods
		for i := range methods {
			methods[i].Body = nil
			methods[i].Instructions = nil
		}
	}
}
