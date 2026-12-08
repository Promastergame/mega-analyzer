package main

import (
	"strings"

	"mega-analyzer/pkg/internal/apkid"
	"mega-analyzer/pkg/internal/types"
)

func applyAPKIDBuildContext(rep *apkid.Report, result *types.AnalysisResult) {
	if rep == nil {
		return
	}
	rep.BuildContext = ""
	if result != nil {
		var classes, shortNameClasses int
		for _, file := range result.Files {
			if file == nil || file.IsLibrary || !file.IsAppCode || file.SmaliClass == nil {
				continue
			}
			classes++
			if file.ObfuscationDensity > 0.40 {
				shortNameClasses++
			}
			for _, match := range file.Matches {
				if match.Category != types.CategoryObfuscator && match.Category != types.CategoryShortNameObservation {
					continue
				}
				text := strings.ToLower(match.Text + " " + match.Context + " " + match.Pattern)
				if strings.Contains(text, "r8 without marker") || strings.Contains(text, "r8 (without marker)") {
					rep.BuildContext = "R8 without marker (structural evidence); compiler signature is a fallback fingerprint"
				}
			}
		}
		if rep.BuildContext == "" && shortNameClasses >= 3 && shortNameClasses*2 >= classes {
			rep.BuildContext = "high short-name density in app code; compatible with R8/ProGuard; compiler not established by names"
		}
	}
	rep.RefreshSummary()
}
