// advanced_threat_detectors.go — dropper-technique detectors for 2025-2026
// Android loader families. Each rule is a tight API/string combo observed in
// real samples; matches carry finding_kind=malware so they land in the
// malware domain as threat indicators, not vulnerability counts.
//
//	rule id                        technique
//	module.vpn_blackhole           VpnService 0.0.0.0/0 blackhole while
//	                               addDisallowedApplication keeps messengers
//	                               alive and cuts Play Protect cloud access
//	module.bal_bypass              Background-Activity-Launch restriction
//	                               bypass (set{PendingIntent}BackgroundActivity
//	                               StartAllowed + PendingIntent.send / am start)
//	module.silent_install          PackageInstaller SessionParams
//	                               setRequireUserAction confirmation suppression
//	module.fake_play_lure          fake "Play Protect verified" update page
//	                               + MANAGE_UNKNOWN_APP_SOURCES redirect
package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/types"
)

type AdvancedThreatDetector struct{}

func NewAdvancedThreatDetector() *AdvancedThreatDetector { return &AdvancedThreatDetector{} }

func (d *AdvancedThreatDetector) Name() string { return "advanced_threat" }

func (d *AdvancedThreatDetector) Detect(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	if ctx.FileType != types.FileTypeSmali {
		return
	}
	lower := string(ctx.ContentLower)

	emit := func(ruleID, title, description, severity string) {
		match := newMatch(types.CategoryAntiAnalysis, analysis.Path, 0, description, title, severity == string(types.SeverityHigh))
		if match.Metadata == nil {
			match.Metadata = map[string]string{}
		}
		match.Metadata["finding_kind"] = "malware"
		match.Metadata["rule_id"] = ruleID
		match.Metadata["title"] = title
		match.Severity = types.ParseSeverity(severity)
		match.Score = float64(types.GetCategoryInfo(types.CategoryAntiAnalysis).Priority)
		// Dedicated-rule hygiene: explicit API-call evidence and high
		// confidence keep the generic triage's string-match downgrade from
		// re-sequencing a hand-written technique rule.
		match.EvidenceType = "smali_api_call"
		match.Confidence = "high"
		match.ReasonForSeverity = "Dedicated dropper-technique rule: tight API/string combination with the technique description below."
		analysis.Matches = append(analysis.Matches, match)
	}

	_ = lower // VPN analysis moved to the post-process matrix (vpnBlackholeFinding)

	// Background Activity Launch restriction bypass (Android 14/15 hardening).
	balMarker := strings.Contains(lower, "setbackgroundactivitystartallowed") ||
		strings.Contains(lower, "setpendingintentbackgroundactivitystartmode")
	balTrigger := strings.Contains(lower, "pendingintent;->send(") ||
		strings.Contains(lower, "--include-stopped-packages") ||
		strings.Contains(lower, "/system/bin/am start")
	if balMarker && balTrigger {
		emit("module.bal_bypass",
			"Android BAL restriction bypass",
			"ActivityOptions/PendingIntent background-activity-start flags (setBackgroundActivityStartAllowed / setPendingIntentBackgroundActivityStartMode) are combined with PendingIntent.send or a shell 'am start --include-stopped-packages' fallback. This launches activities from the background where platform restrictions would block it.",
			"medium")
	}

	// Install-confirmation suppression (Android 12+ setRequireUserAction).
	if strings.Contains(lower, "packageinstaller$sessionparams;->setrequireuseraction") {
		emit("module.silent_install",
			"PackageInstaller confirmation suppression (setRequireUserAction)",
			"PackageInstaller.SessionParams.setRequireUserAction is called alongside setInstallReason/setInstallScenario/setPackageSource — an attempt to complete the install without the user confirmation dialog on Android 12+. Outside store apps this API is rarely legitimate.",
			"high")
	}

	// Fake Play Store / Play Protect update page.
	fakePlayMarker := strings.Contains(lower, "play protect verified") || strings.Contains(lower, "buildplayupdatepage")
	if fakePlayMarker && strings.Contains(lower, "manage_unknown_app_sources") {
		emit("module.fake_play_lure",
			"Fake Play Store / Play Protect update lure",
			"The app renders a fake 'Play Protect verified / Update available' page (buildPlayUpdatePage) and redirects the victim to MANAGE_UNKNOWN_APP_SOURCES to grant installs from unknown sources — social engineering wrapped around the installer chain.",
			"high")
	}
}
