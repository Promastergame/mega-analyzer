package main

import (
	"sort"

	"mega-analyzer/pkg/internal/pipeline"
	"mega-analyzer/pkg/internal/types"
)

// gnnMinGraphNodes skips degenerate graphs: functions with fewer than three
// CFG nodes carry little structure for message passing.
const gnnMinGraphNodes = 3

// The classifier's graph and accounting unit is a method, not an entire class.
type gnnMethodEntry struct {
	path            string
	file            *types.FileAnalysis
	method          *types.SmaliMethod
	methodIndex     int
	diagnosticIndex int
	deferredSDK     string
}

func scheduleGNNMethods(result *types.AnalysisResult, diagnosticIndices map[string]int) []gnnMethodEntry {
	hints := pipeline.MinifiedGMSSchedulingHints(result)
	entries := make([]gnnMethodEntry, 0, len(result.Files))
	for path, file := range result.Files {
		if file == nil || file.SmaliClass == nil || file.IsLibrary && !file.IsAppCode {
			continue
		}
		for i := range file.SmaliClass.Methods {
			m := &file.SmaliClass.Methods[i]
			if len(m.Body) < gnnMinGraphNodes || m.Access.IsNative() || m.Access.IsAbstract() {
				continue
			}
			diagnosticIndex := -1
			if index, exists := diagnosticIndices[gnnDiagnosticKey(path, i)]; exists {
				diagnosticIndex = index
			}
			entries = append(entries, gnnMethodEntry{
				path: path, file: file, method: m, methodIndex: i, diagnosticIndex: diagnosticIndex,
				deferredSDK: hints[path],
			})
		}
	}
	// Ambiguous and app-owned methods run first under the existing stage
	// deadline; corroborated SDK helpers are still inferred if time permits.
	// Keep the heaviest-first strategy inside each group to avoid a worker tail.
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if (a.deferredSDK == "") != (b.deferredSDK == "") {
			return a.deferredSDK == ""
		}
		if len(a.method.Body) != len(b.method.Body) {
			return len(a.method.Body) > len(b.method.Body)
		}
		if a.path != b.path {
			return a.path < b.path
		}
		if as, bs := a.method.FullSignature(a.file.SmaliClass.Name), b.method.FullSignature(b.file.SmaliClass.Name); as != bs {
			return as < bs
		}
		return a.methodIndex < b.methodIndex
	})
	return entries
}
