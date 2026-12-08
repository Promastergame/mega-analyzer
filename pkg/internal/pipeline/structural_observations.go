package pipeline

import (
	"fmt"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Surface the measured code structure independently of optional correlation
// generation. Ordinary R8/ProGuard output is a common explanation.
func shortNameObservations(result *types.AnalysisResult) []finding.Finding {
	groups := map[string][]string{}
	for path, file := range result.Files {
		if file == nil || !file.IsAppCode || file.IsLibrary || file.SmaliClass == nil || file.ObfuscationDensity <= 0.40 {
			continue
		}
		name := strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(file.SmaliClass.Name, "L"), ";"), ".", "/")
		if strings.Contains(name, "$$ExternalSynthetic") {
			continue
		}
		parts := strings.Split(name, "/")
		if len(parts) < 3 {
			continue
		}
		key := strings.Join(parts[:2], "/")
		groups[key] = append(groups[key], path)
	}
	packages := make([]string, 0, len(groups))
	for pkg, paths := range groups {
		if len(paths) >= 2 {
			packages = append(packages, pkg)
		}
	}
	sort.Strings(packages)
	var items []finding.Finding
	for _, pkg := range packages {
		paths := groups[pkg]
		sort.Strings(paths)
		desc := fmt.Sprintf("%d application classes in %s have more than 40%% short method names. This is a measured naming pattern, compatible with ordinary build obfuscation; it does not establish concealed behavior or malicious intent.", len(paths), pkg)
		loc := finding.Location{File: paths[0], Line: 1}
		item := finding.FromLegacy(finding.LegacyInput{RuleID: "code.short_name_cluster", Detector: "code_structure", Kind: finding.KindInventory,
			Category: string(types.CategoryShortNameObservation), Title: "Short-name code structure in " + pkg,
			Description: desc, Severity: "info", Confidence: 1, Location: loc, EvidenceType: "code_structure", Evidence: pkg})
		item.Locations, item.Evidence = nil, nil
		for _, path := range paths {
			loc := finding.Location{File: path, Line: 1, Class: result.Files[path].SmaliClass.Name}
			item.Locations = append(item.Locations, loc)
			snippet := fmt.Sprintf("short_method_name_density=%.3f", result.Files[path].ObfuscationDensity)
			item.Evidence = append(item.Evidence, finding.NewEvidence("code_structure", "Measured class naming density", snippet, loc))
		}
		item.Explanation = &finding.Explanation{Status: "observation", Summary: desc,
			Limitations: []string{"Short identifiers do not identify a packer, malware family, or any executed behavior."}}
		items = append(items, item)
	}
	return items
}
