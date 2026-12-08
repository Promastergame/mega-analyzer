package pipeline

import (
	"fmt"

	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/types"
)

// Country reads are a single API inventory observation, not separate banking
// evasion findings. SDK device-information collection belongs to SDK inventory
// rather than the application's finding lists.
func filterLocaleRuleObservations(result *types.AnalysisResult) {
	if result == nil || len(result.RuleMatches) == 0 {
		return
	}
	classifier := filter.NewFilter()
	seen := make(map[string]int)
	kept := make([]types.Match, 0, len(result.RuleMatches))
	for _, match := range result.RuleMatches {
		rule := firstNonEmpty(match.Metadata["rule_id"], match.Pattern)
		if (rule != "bank_evasion_geo_targeting" && rule != "evasion_country_check") ||
			match.Metadata["finding_kind"] == "vulnerability" || match.Metadata["finding_kind"] == "malware" {
			kept = append(kept, match)
			continue
		}
		path := filter.CanonicalSmaliPath(filter.EmbeddedClassificationPath(match.File))
		file := result.Files[match.File]
		if file != nil && file.IsLibrary || !classifier.IsAppCode(path) {
			continue
		}
		if match.Line > 0 {
			key := fmt.Sprintf("%s:%d", path, match.Line)
			if index, exists := seen[key]; exists {
				// The generic name is appropriate even outside financial apps.
				if rule == "evasion_country_check" {
					kept[index] = match
				}
				continue
			}
			seen[key] = len(kept)
		}
		kept = append(kept, match)
	}
	result.RuleMatches = kept
}
