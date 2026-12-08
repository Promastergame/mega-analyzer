package pipeline

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// isSidecarReportPath reports whether a finding location points at a sidecar
// report file — the scanner's own output — rather than a scanned APK entry.
func isSidecarReportPath(path string) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	return strings.HasPrefix(p, "mobsf/") || strings.HasPrefix(p, "medium/") ||
		strings.HasPrefix(p, "engine/") || strings.HasPrefix(p, "correlation/")
}

// prioritizeCanonicalHotspots runs after final finding conversion and filtering.
// File review priority follows the strongest unique actionable finding, not the
// number of raw references left after deduplication. It never changes global risk.
func prioritizeCanonicalHotspots(result *types.AnalysisResult) {
	if result == nil {
		return
	}
	byPath := make(map[string]*types.Hotspot, len(result.Hotspots))
	filesByPath := make(map[string]*types.FileAnalysis, len(result.Files))
	for path, file := range result.Files {
		filesByPath[hotspotPathKey(path)] = file
	}
	for _, old := range result.Hotspots {
		hs := old
		hs.Score = 10 // retained observations have low review priority
		hs.ActionableCount, hs.StrongestSeverity = 0, ""
		hs.Reasons = []string{"Static observations retained for review; no actionable canonical finding is established for this file."}
		byPath[hotspotPathKey(hs.Path)] = &hs
	}
	// Concrete capability observations can be useful review entry points even
	// when the old density threshold omitted the file. Their fixed priorities
	// stay below the weakest actionable severity and never change global risk.
	observationPriority := make(map[string]float64)
	observationKinds := make(map[string]map[types.Category]string)
	reviewCount := make(map[string]int)
	reviewCategories := make(map[string]map[types.Category]bool)
	findings := finding.Dedupe(result.Findings)
	addObservation := func(path string, priority float64, category types.Category, reason string) {
		key := hotspotPathKey(path)
		file := filesByPath[key]
		if file == nil || file.IsLibrary {
			return
		}
		hs := byPath[key]
		if hs == nil {
			hs = &types.Hotspot{Path: path, IsAppCode: file.IsAppCode, Importance: file.Importance,
				MatchCount: len(file.Matches), DecisionPoints: file.DecisionPoints}
			for _, match := range file.Matches {
				if match.IsCritical {
					hs.CriticalCount++
				}
			}
			byPath[key] = hs
		}
		if priority > observationPriority[key] {
			observationPriority[key] = priority
		}
		if observationKinds[key] == nil {
			observationKinds[key] = make(map[types.Category]string)
		}
		observationKinds[key][category] = reason
	}
	componentPriorities := manifestClassPriorities(result)
	for _, file := range result.Files {
		if file == nil || file.SmaliClass == nil {
			continue
		}
		if rank, ok := componentPriorities["L"+serviceClassDescriptor(file.SmaliClass.Name)+";"]; ok {
			addObservation(file.Path, 15-float64(rank), types.CategorySecurity, "Manifest entry point or direct callee; prioritized for code review.")
		}
	}
	for _, item := range findings {
		if item.Kind == finding.KindInventory && item.Explanation != nil && item.Explanation.Status == "needs_context" {
			seen := make(map[string]bool)
			for _, loc := range hotspotOperationLocations(item) {
				key := hotspotPathKey(loc.File)
				if key == "" || seen[key] {
					continue
				}
				seen[key] = true
				reviewCount[key]++
				if reviewCategories[key] == nil {
					reviewCategories[key] = make(map[types.Category]bool)
				}
				reviewCategories[key][types.Category(item.Category)] = true
			}
		}
		priority, reason := hotspotCapabilityPriority(item)
		if priority == 0 {
			continue
		}
		for _, location := range hotspotOperationLocations(item) {
			addObservation(location.File, priority, hotspotCapabilityCategory(item), reason)
		}
	}
	for key, reason := range recoveredMediaHotspotSources(result) {
		if file := filesByPath[key]; file != nil {
			addObservation(firstNonEmpty(file.Path, key), 14.5, types.CategoryMediaAnomaly, reason)
		}
	}
	for _, item := range findings {
		if item.Kind != finding.KindVulnerability && item.Kind != finding.KindMalware {
			continue
		}
		priority := hotspotSeverityPriority(item.Severity)
		if priority == 0 {
			continue
		}
		seenLocations := make(map[string]bool)
		// Global permissions may be cited as prerequisites for a code rule.
		// They support that rule without making the manifest its execution site.
		supportingPermission := make(map[string]bool)
		operationEvidence := make(map[string]bool)
		for _, evidence := range item.Evidence {
			key := hotspotPathKey(evidence.Location.File)
			if evidence.Type == "rule_permission" {
				supportingPermission[key] = true
			} else {
				operationEvidence[key] = true
			}
		}
		for _, location := range item.Locations {
			key := hotspotPathKey(location.File)
			// Sidecar report files (mobsf/apkid.json, mobsf/MANIFEST_AUDIT.md,
			// medium/*.md) are the scanner's own outputs — they must not rank
			// in "Files to inspect" above the APK entries they examined.
			// Sidecar findings map back to real targets via the "target:"
			// stage; anything that still lands here is skipped.
			if key == "" || seenLocations[key] || isSidecarReportPath(location.File) ||
				(supportingPermission[key] && !operationEvidence[key]) {
				continue
			}
			seenLocations[key] = true
			hs := byPath[key]
			if hs == nil {
				hs = &types.Hotspot{Path: location.File}
				if file := filesByPath[key]; file != nil {
					hs.IsAppCode, hs.Importance = file.IsAppCode, file.Importance
					hs.DecisionPoints = file.DecisionPoints
					hs.MatchCount = len(file.Matches)
					for _, match := range file.Matches {
						if match.IsCritical {
							hs.CriticalCount++
						}
					}
				}
				byPath[key] = hs
			}
			hs.ActionableCount++
			strongest := priority > hotspotSeverityPriority(hs.StrongestSeverity)
			if strongest {
				hs.StrongestSeverity = strings.ToUpper(item.Severity)
				hs.Reasons = []string{fmt.Sprintf("Strongest finding: %s (%s).", firstNonEmpty(item.Title, item.RuleID), hs.StrongestSeverity)}
			}
			category := types.Category(item.Category)
			if category != "" {
				present := false
				for i, old := range hs.Categories {
					if old != category {
						continue
					}
					present = true
					if strongest && i > 0 {
						copy(hs.Categories[1:i+1], hs.Categories[:i])
						hs.Categories[0] = category
					}
					break
				}
				if !present {
					if strongest {
						hs.Categories = append([]types.Category{category}, hs.Categories...)
					} else {
						hs.Categories = append(hs.Categories, category)
					}
				}
			}
		}
	}
	result.Hotspots = make([]types.Hotspot, 0, len(byPath))
	for _, hs := range byPath {
		if hs.ActionableCount > 0 {
			// Keep each severity in its own display band. Independent findings
			// break ties inside the band; occurrences never increase priority.
			hs.Score = hotspotSeverityPriority(hs.StrongestSeverity) + min(float64(hs.ActionableCount-1)*0.5, 4)
			hs.Reasons = append([]string{fmt.Sprintf("%d unique actionable finding(s); strongest severity %s. Raw pattern occurrences do not set this priority.", hs.ActionableCount, hs.StrongestSeverity)}, hs.Reasons...)
		} else if priority := observationPriority[hotspotPathKey(hs.Path)]; priority > 0 {
			if priority <= 2 {
				continue // routine digest/flag inventory remains in the observation table
			}
			hs.Score = priority
			kinds := observationKinds[hotspotPathKey(hs.Path)]
			hs.Categories = make([]types.Category, 0, len(kinds))
			for category := range kinds {
				hs.Categories = append(hs.Categories, category)
			}
			sort.Slice(hs.Categories, func(i, j int) bool {
				a, b := hs.Categories[i], hs.Categories[j]
				if hotspotCapabilityCategoryOrder(a) != hotspotCapabilityCategoryOrder(b) {
					return hotspotCapabilityCategoryOrder(a) > hotspotCapabilityCategoryOrder(b)
				}
				return a < b
			})
			hs.Reasons = []string{"Capability observations guide file review; they do not establish a vulnerability or malware execution. Raw reference counts do not set this priority."}
			for _, category := range hs.Categories {
				hs.Reasons = append(hs.Reasons, kinds[category])
			}
		}
		result.Hotspots = append(result.Hotspots, *hs)
	}
	sort.Slice(result.Hotspots, func(i, j int) bool {
		a, b := result.Hotspots[i], result.Hotspots[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.ActionableCount == 0 && b.ActionableCount == 0 {
			aKey, bKey := hotspotPathKey(a.Path), hotspotPathKey(b.Path)
			if reviewCount[aKey] != reviewCount[bKey] {
				return reviewCount[aKey] > reviewCount[bKey]
			}
			aKinds, bKinds := len(reviewCategories[aKey]), len(reviewCategories[bKey])
			if aKinds != bKinds {
				return aKinds > bKinds
			}
			aKinds, bKinds = hotspotReviewCapabilityCount(observationKinds[aKey]), hotspotReviewCapabilityCount(observationKinds[bKey])
			if aKinds != bKinds {
				return aKinds > bKinds
			}
			if len(a.Categories) != len(b.Categories) {
				return len(a.Categories) > len(b.Categories)
			}
		}
		if a.IsAppCode != b.IsAppCode {
			return a.IsAppCode
		}
		if a.Importance != b.Importance {
			return a.Importance > b.Importance
		}
		return a.Path < b.Path
	})
	if len(result.Hotspots) > 50 {
		result.Hotspots = result.Hotspots[:50]
	}
}

func promoteCapabilityCategory(hs *types.Hotspot, category types.Category) {
	if category == "" {
		return
	}
	for i, old := range hs.Categories {
		if old == category {
			copy(hs.Categories[1:i+1], hs.Categories[:i])
			hs.Categories[0] = category
			return
		}
	}
	hs.Categories = append([]types.Category{category}, hs.Categories...)
}

func hotspotCapabilityPriority(item finding.Finding) (float64, string) {
	if item.Kind != finding.KindInventory {
		return 0, ""
	}
	if item.RuleID == "privacy.device_identifier_http_post_candidate" {
		// This record cites source, wrappers and network context. It must not
		// assign every cited file the source endpoint's device-ID capability.
		return 0, ""
	}
	switch types.Category(item.Category) {
	case types.CategoryDigestObservation, types.CategoryCryptoObservation, types.CategoryPendingIntentReview:
		return 2, "Routine API inventory"
	case types.CategoryDynamicLoad:
		return 14, "Runtime code loading API references require payload provenance review."
	case types.CategoryNetworkCall:
		return 12, "Network API references require data and endpoint review."
	case types.CategoryDeviceIdentifierObservation:
		return 13, "Device identifier API references require collection and use review."
	case types.CategoryInstalledAppsObservation:
		return 13, "Installed-package enumeration API references require purpose and data-use review."
	case types.CategoryMediaAnomaly:
		return 11, "A media/container structural anomaly requires format review. Entropy or archive markers alone do not establish executable content."
	case types.CategoryCustomKeyword:
		if item.Title == "Custom keyword [device]" {
			return 13, "Device identifier keyword/API references require collection and use review."
		}
	}
	if item.RuleID == "privacy_installed_apps_scan" || item.RuleID == "bank_target_package_scan" || item.RuleID == "recon_installed_packages" {
		return 13, "Installed-package enumeration API references require purpose and data-use review."
	}
	return 0, ""
}

func hotspotCapabilityCategory(item finding.Finding) types.Category {
	category := types.Category(item.Category)
	if category == types.CategoryCustomKeyword && item.Title == "Custom keyword [device]" {
		return types.CategoryDeviceIdentifierObservation
	}
	if item.RuleID == "privacy_installed_apps_scan" || item.RuleID == "bank_target_package_scan" || item.RuleID == "recon_installed_packages" {
		return types.CategoryInstalledAppsObservation
	}
	return category
}

// This tie-breaker counts different capabilities, never repeated lines or hits.
func hotspotReviewCapabilityCount(kinds map[types.Category]string) int {
	count := 0
	for category := range kinds {
		if hotspotCapabilityCategoryOrder(category) > 2 {
			count++
		}
	}
	return count
}

func hotspotCapabilityCategoryOrder(category types.Category) int {
	switch category {
	case types.CategoryMediaAnomaly:
		return 15
	case types.CategoryDynamicLoad:
		return 14
	case types.CategoryDeviceIdentifierObservation:
		return 13
	case types.CategoryInstalledAppsObservation:
		return 12
	case types.CategoryNetworkCall:
		return 11
	default:
		return 2
	}
}

func hotspotOperationLocations(item finding.Finding) []finding.Location {
	permissionOnly := make(map[string]bool)
	operation := make(map[string]bool)
	for _, evidence := range item.Evidence {
		key := hotspotPathKey(evidence.Location.File)
		if evidence.Type == "rule_permission" {
			permissionOnly[key] = true
		} else {
			operation[key] = true
		}
	}
	var locations []finding.Location
	for _, location := range item.Locations {
		key := hotspotPathKey(location.File)
		if !permissionOnly[key] || operation[key] {
			locations = append(locations, location)
		}
	}
	return locations
}

// A validated artifact by itself does not prove that its code was scanned. A
// recovered class analysis with the artifact's hash supplies that second link.
func recoveredMediaHotspotSources(result *types.AnalysisResult) map[string]string {
	sources := make(map[string]string)
	if result.CodeRecovery == nil {
		return sources
	}
	for _, artifact := range result.CodeRecovery.Artifacts {
		if artifact.Kind != "dex" || artifact.Status != "verified" || artifact.SourceProofKind != "static_code_reconstruction" || artifact.SHA256 == "" {
			continue
		}
		prefix := "recovered_code/" + artifact.SHA256 + ".dex#code/"
		scanned := false
		for key, file := range result.Files {
			if file != nil && file.SmaliClass != nil && file.Hash == artifact.SHA256 && strings.HasPrefix(hotspotPathKey(key), prefix) {
				scanned = true
				break
			}
		}
		if !scanned {
			continue
		}
		for _, source := range types.RecoveredAssetSourcePaths(artifact.Metadata["source_path"]) {
			key := hotspotPathKey(source)
			for path, file := range result.Files {
				if hotspotPathKey(path) != key || file == nil {
					continue
				}
				for _, match := range file.Matches {
					if match.Category == types.CategoryMediaAnomaly {
						sources[key] = "Static reconstruction links this asset to validated DEX " + artifact.SHA256 + " whose recovered code was scanned. The asset can be a fragment rather than an independently extractable archive; execution is not established."
						break
					}
				}
			}
		}
	}
	return sources
}

func hotspotPathKey(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	return filepath.ToSlash(filepath.Clean(strings.ReplaceAll(path, "\\", "/")))
}

func hotspotSeverityPriority(severity string) float64 {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 55
	case "high":
		return 40
	case "medium":
		return 25
	case "low":
		return 15
	default:
		return 0
	}
}
