package pipeline

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func detectManifestVisibility(manifest *axml.Manifest, supplements *manifestBridgeSupplements, ctx *FileDetectContext, analysis *types.FileAnalysis) {
	hasApplication := supplements.hasApplication
	if !hasApplication && axml.IsBinaryXML(ctx.Content) {
		hasApplication = bridgeCollectSupplements(manifest.XMLBytes).hasApplication
	}
	if !hasApplication || manifest.Package == "" {
		return
	}
	hasLauncher := false
	for _, activity := range manifest.Activities {
		for _, filter := range activity.IntentFilts {
			if slices.Contains(filter.Actions, manifestMainAction) &&
				(slices.Contains(filter.Categories, manifestLauncherCat) ||
					slices.Contains(filter.Categories, "android.intent.category.LEANBACK_LAUNCHER")) {
				hasLauncher = true
			}
		}
		if activity.Name == "" || !activity.ExcludeFromRecents || !activity.NoHistory {
			continue
		}
		flags := []string{"excludeFromRecents=true", "noHistory=true"}
		if activity.FinishOnTaskLaunch {
			flags = append(flags, "finishOnTaskLaunch=true")
		}
		if activity.TaskAffinityDeclared && activity.TaskAffinity == "" {
			flags = append(flags, "taskAffinity=\"\"")
		}
		manifestVisibilityObservation(analysis, bridgeComponentLine(supplements, ctx, activity.Name),
			"android.manifest.limited_activity_visibility", "Activity excluded from Recents and history",
			activity.Name+" ("+strings.Join(flags, ", ")+")",
			"Transient and setup activities can use these flags. Whether and when the activity starts remains unverified.")
	}
	if !hasLauncher {
		manifestVisibilityObservation(analysis, supplements.applicationLine(ctx), "android.manifest.no_launcher_entry",
			"No launcher entry declared", manifest.Package+" has no activity or alias with MAIN and LAUNCHER or LEANBACK_LAUNCHER in the same filter.",
			"The manifest can describe a service-only or companion application. Device-specific launch surfaces remain unverified.")
	}
	for _, receiver := range manifest.Receivers {
		if receiver.Name == "" || receiver.Enabled != nil && !*receiver.Enabled {
			continue
		}
		var actions []string
		for _, filter := range receiver.IntentFilts {
			if filter.Priority != math.MaxInt32 {
				continue
			}
			for _, action := range filter.Actions {
				switch action {
				case "android.intent.action.BOOT_COMPLETED", "android.intent.action.LOCKED_BOOT_COMPLETED",
					"android.intent.action.USER_PRESENT", "android.intent.action.MY_PACKAGE_REPLACED",
					"android.intent.action.QUICKBOOT_POWERON", "com.htc.intent.action.QUICKBOOT_POWERON":
					actions = append(actions, action)
				}
			}
		}
		if len(actions) == 0 {
			continue
		}
		slices.Sort(actions)
		manifestVisibilityObservation(analysis, bridgeComponentLine(supplements, ctx, receiver.Name),
			"android.manifest.lifecycle_receiver_max_priority", "Lifecycle broadcast receiver requests maximum priority",
			fmt.Sprintf("%s declares priority %d for %s", receiver.Name, math.MaxInt32, strings.Join(slices.Compact(actions), ", ")),
			"Android versions can restrict delivery and priority. The declaration does not establish that any handler ran.")
	}
}

func manifestVisibilityObservation(analysis *types.FileAnalysis, line int, rule, title, evidence, limitation string) {
	m := newMatch(types.CategoryManifestInfo, analysis.Path, line, evidence, evidence, false)
	m.Severity, m.Score, m.EvidenceType = types.SeverityInfo, 0, "manifest_declaration"
	m.Metadata = map[string]string{"rule_id": rule, "title": title, "finding_kind": "inventory"}
	m.Explanation = &finding.Explanation{Status: "observation", Summary: evidence, Limitations: []string{limitation}}
	analysis.Matches = append(analysis.Matches, m)
}
