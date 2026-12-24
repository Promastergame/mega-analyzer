package pipeline

import (
	"net"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func brandDomainFindings(result *types.AnalysisResult) []finding.Finding {
	if result.AppPackage == "" {
		return nil
	}
	paths := make([]string, 0, len(result.Files))
	for path, file := range result.Files {
		if file != nil && !file.IsLibrary {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	const rule = "network.brand_domain_lookalike"
	brands := make(map[string]string)
	var items []finding.Finding
	for _, file := range paths {
		for _, match := range result.Files[file].Matches {
			host := match.Metadata["host"]
			if match.Metadata["rule_id"] == nativeNetworkStringRule {
				host = match.Pattern
				if name, _, err := net.SplitHostPort(host); err == nil {
					host = name
				}
			}
			host = strings.TrimSuffix(strings.ToLower(host), ".")
			if host == "" {
				continue
			}
			brand, checked := brands[host]
			if !checked {
				brand = networkrefs.SimilarBrandDomain(host)
				brands[host] = brand
			}
			if brand == "" {
				continue
			}
			loc := finding.Location{File: firstNonEmpty(match.File, canonicalArtifactPath(result.TargetDir, file)), Line: match.Line}
			const title = "Possible brand lookalike domain"
			description := host + " resembles " + brand + " by the spelling of its parent domain."
			item := finding.FromLegacy(finding.LegacyInput{
				RuleID: rule, Detector: "networkrefs", Kind: finding.KindInventory,
				Category: string(types.CategoryNetworkEndpoint), Title: title, Description: description,
				Severity: "medium", Confidence: 0.6, EvidenceType: "static_network_reference", Evidence: host, Location: loc,
			})
			if section, offset := match.Metadata["elf_section"], match.Metadata["file_offset"]; section != "" && offset != "" {
				item.Evidence[0].Description = section + " string at file offset " + offset
			}
			item.Fingerprint = finding.Fingerprint(rule, finding.Location{}, host)
			item.ID = item.Fingerprint
			item.Explanation = &finding.Explanation{Status: "needs_context", Summary: description,
				Limitations: []string{
					"Name resemblance leaves ownership, intent and any connection unverified.",
					"Brand resemblance checks cover common suffixes and selected country-code registration categories; unsupported structures are skipped.",
				}}
			items = append(items, item)
		}
	}
	return items
}
