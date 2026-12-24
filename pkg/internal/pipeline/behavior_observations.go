package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const installedPackagesRule = "recon_installed_packages"

// normalizeBehaviorObservations merges engines' descriptions of the same API
// site while preserving their evidence and provenance. It also accepts legacy
// IDs so refreshing an older report cannot resurrect the duplicate labels.
func normalizeBehaviorObservations(items []finding.Finding) []finding.Finding {
	items = dedupeAccessibilityObservations(items)
	hasReceiverDeclarations := false
	for _, item := range items {
		hasReceiverDeclarations = hasReceiverDeclarations || item.RuleID == "manifest.sms_boot_receiver_declarations"
	}
	merged := make([]finding.Finding, 0, len(items))
	for _, item := range items {
		if item.RuleID == "bank_target_usage_stats_detect" {
			item.Category = string(types.CategoryForegroundAppObservation)
			item.Title = "Foreground application monitoring via Usage Stats"
			item.Description = "App code queries UsageStatsManager to identify recent or foreground application activity. Banking targets, SMS interception, phishing and misuse of the returned package names are not established by this API alone."
			item.Kind, item.Severity = finding.KindInventory, "info"
			item.CWE, item.MASVS = nil, nil
			item.Explanation = &finding.Explanation{Status: "observation", Summary: item.Description,
				Limitations: []string{"Static references do not prove Usage Access or privileged grants, execution, banking targets or malicious intent."},
				NextChecks:  []string{"Review consumers of the foreground package name for overlay/adware triggers, specific target lists or other sensitive behavior."}}
		}
		if hasReceiverDeclarations && item.RuleID == "manifest.permission_profile.sms_boot_internet" {
			continue // the exact component/filter observation supersedes this coarse permission profile
		}
		if !isInstalledPackagesRule(item.RuleID) {
			merged = append(merged, groupNativeABIReference(item))
			continue
		}
		var primary *finding.Evidence
		for i := range item.Evidence {
			evidence := &item.Evidence[i]
			if evidence.Type != "rule_api_call" || !strings.Contains(evidence.Snippet, "->getInstalledPackages(") {
				continue
			}
			if primary == nil || evidence.Location.File < primary.Location.File ||
				(evidence.Location.File == primary.Location.File && evidence.Location.Line < primary.Location.Line) {
				primary = evidence
			}
		}
		item.RuleID = installedPackagesRule
		item.Kind, item.Severity = finding.KindInventory, "info"
		item.Category = string(types.CategoryInstalledAppsObservation)
		item.Title = "Installed package enumeration APIs"
		item.Description = "An installed-package enumeration API is referenced. Package-info calls are supporting API context; specific target packages, collection purpose and transmission of the resulting list are not established."
		item.CWE, item.MASVS = nil, nil
		item.Explanation = &finding.Explanation{Status: "observation", Summary: item.Description,
			Conditions:  []string{"Primary API evidence: PackageManager.getInstalledPackages; package-info calls, if present, are secondary context."},
			Limitations: []string{"Static references do not establish execution, package visibility, banking targets or transmission of the enumerated list."},
			NextChecks:  []string{"Review the cited caller, Android package-visibility constraints and uses of the returned package list."}}
		if primary != nil {
			item.Fingerprint = finding.Fingerprint(installedPackagesRule, primary.Location, primary.Snippet)
			item.ID = item.Fingerprint
			locations := []finding.Location{primary.Location}
			for _, location := range item.Locations {
				if location != primary.Location {
					locations = append(locations, location)
				}
			}
			item.Locations = locations
		}
		for i := range item.Evidence {
			if strings.Contains(item.Evidence[i].Snippet, "->getPackageInfo(") {
				item.Evidence[i].Description = "Secondary API context: PackageManager.getPackageInfo; does not establish targeted-package enumeration."
			}
		}
		item.Occurrences = 1
		merged = append(merged, item)
	}
	// Loading sites may gain a reference to a scored recovered DEX during
	// refresh. Classify the union of their witnesses, including late evidence.
	merged = finding.Dedupe(merged)
	for i := range merged {
		merged[i] = normalizeRuntimeLoadingFinding(merged[i])
		if merged[i].RuleID == installedPackagesRule || strings.HasPrefix(merged[i].RuleID, accessibilityAPIRulePrefix) {
			merged[i].Occurrences = 1 // detector aliases describe one API site
		}
	}
	return merged
}

func groupNativeABIReference(item finding.Finding) finding.Finding {
	if item.Kind != finding.KindInventory || len(item.Evidence) == 0 {
		return item
	}
	evidence := item.Evidence[0]
	identity := evidence.Snippet
	if evidence.Type == "native_rodata_marker" {
		identity = item.RuleID
	}
	if family := types.NativeABIObservationFamily(item.RuleID, evidence.Location.File); family != "" && identity != "" {
		item.Fingerprint = finding.Fingerprint(item.RuleID, finding.Location{File: family}, identity)
		item.ID = item.Fingerprint
	}
	return item
}

func isInstalledPackagesRule(id string) bool {
	return id == installedPackagesRule || id == "bank_target_package_scan" || id == "privacy_installed_apps_scan"
}
