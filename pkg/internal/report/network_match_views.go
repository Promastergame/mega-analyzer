package report

import (
	"fmt"
	"net/url"
	"strings"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

// displayNetworkMatches folds the two legacy descriptions of the same URL
// witness for Match groups. Canonical findings and source matches retain both
// detector records. Policy findings and distinct lines/endpoints stay separate.
func displayNetworkMatches(analysis *types.FileAnalysis) []types.Match {
	matches := make([]types.Match, 0, len(analysis.Matches))
	seen := make(map[string]int)
	for _, match := range analysis.Matches {
		key := ""
		if match.Category == types.CategoryNetworkEndpoint || match.Category == types.CategoryCleartextTraffic {
			source := firstNonEmpty(match.File, analysis.Path)
			value := strings.ReplaceAll(strings.TrimSpace(match.Pattern), `\/`, `/`)
			rule := match.Metadata["rule_id"]
			if rule == "" || rule == "legacy.cleartext_traffic" || rule == "legacy.network_endpoint" ||
				strings.HasPrefix(rule, "legacy.cleartext_traffic.") || strings.HasPrefix(rule, "legacy.network_endpoint.") {
				if networkrefs.IsLicenseReference(value, source) ||
					networkrefs.IsLegacyContextReferenceRole(networkrefs.ReferenceOnlyNetworkRole(value)) ||
					networkrefs.DocumentationSourceReferenceRole(value, reportSourcePath(source)) != "" ||
					networkrefs.SDKServiceURLReferenceRole(value, canonicalNetworkSource(analysis, source)) != "" {
					continue
				}
				if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" && (parsed.Scheme == "http" || parsed.Scheme == "https") {
					key = fmt.Sprintf("%s\x00%d\x00%s", normalizePath(source), match.Line, value)
				}
			}
		}
		if key != "" {
			if index, ok := seen[key]; ok {
				if match.Category == types.CategoryNetworkEndpoint {
					matches[index] = match
				}
				continue
			}
			seen[key] = len(matches)
		}
		matches = append(matches, match)
	}
	return matches
}
