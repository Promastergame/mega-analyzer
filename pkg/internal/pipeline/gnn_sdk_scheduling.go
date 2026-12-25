package pipeline

import (
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// MinifiedGMSSchedulingHints returns class-local SDK context for the CLI
// protection classifier. The returned files remain eligible for inference.
// A static hint cannot prove a method benign; use it only to order work.
func MinifiedGMSSchedulingHints(result *types.AnalysisResult) map[string]string {
	if result == nil {
		return nil
	}
	var priorities map[string]int
	hints := make(map[string]string)
	candidates := make(map[string][]string) // canonical path -> result.Files keys
	for path, file := range result.Files {
		if file == nil || file.SmaliClass == nil || file.IsLibrary && !file.IsAppCode || isRecoveredContainerPath(path) ||
			gmsSourceArtifact(file.SmaliClass.Source) == "" {
			continue
		}
		if priorities == nil {
			priorities = manifestClassPriorities(result)
		}
		artifact := minifiedGMSArtifact(file, result.AppPackage, priorities)
		if artifact == "" {
			continue
		}
		if r := result.StaticReachability; r != nil {
			for i := range file.SmaliClass.Methods {
				if len(r.MethodPaths[reachKey(path, &file.SmaliClass.Methods[i])]) > 0 {
					artifact = ""
					break
				}
			}
		}
		if artifact != "" {
			hints[path] = artifact
			canonical := canonicalArtifactPath(result.TargetDir, path)
			candidates[canonical] = append(candidates[canonical], path)
		}
	}
	if len(hints) == 0 {
		return nil
	}
	protect := func(path string) {
		for _, key := range candidates[canonicalArtifactPath(result.TargetDir, path)] {
			delete(hints, key)
		}
	}
	for _, item := range result.Findings {
		switch item.Kind {
		case finding.KindHardening, finding.KindMalware, finding.KindVulnerability:
			for _, loc := range item.Locations {
				protect(loc.File)
			}
			for _, step := range item.Steps {
				protect(step.File)
			}
		}
	}
	for _, flow := range result.DataFlows {
		protect(flow.Location.File)
		for _, step := range flow.Path {
			protect(step.File)
		}
	}
	return hints
}
