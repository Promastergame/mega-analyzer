package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func briefBootRow(class string, sdk bool) RecoveredComponentView {
	location := finding.Location{File: "recovered_code/stage.dex#code/" + strings.ReplaceAll(class, ".", "/") + ".smali", Class: class, Method: "onReceive", Line: 23}
	return RecoveredComponentView{
		Class: class, Kind: "receiver", SDK: sdk, Definition: location,
		Actions:   []string{"android.intent.action.BOOT_COMPLETED"},
		Callbacks: []finding.Evidence{finding.NewEvidence("component_callback", "Recovered receiver lifecycle", "onReceive(Landroid/content/Context;Landroid/content/Intent;)V", location)},
	}
}

func TestPlainBriefBootReceiverUsesApplicationScope(t *testing.T) {
	const app = "app.logic.system.radiantmxzafzhmsoymifz"
	const sdk = "androidx.work.impl.background.systemalarm.RescheduleReceiver"
	for _, lang := range []Language{"en", "ru"} {
		for _, reverse := range []bool{false, true} {
			rows := []RecoveredComponentView{briefBootRow(app, false), briefBootRow(sdk, true)}
			if reverse {
				rows[0], rows[1] = rows[1], rows[0]
			}
			brief := buildPlainBrief(ReportView{RecoveredComponents: rows}, lang)
			if !strings.Contains(brief.Meaning, app) || strings.Contains(brief.Meaning, sdk) {
				t.Errorf("SDK receiver replaced app receiver: lang=%s reverse=%v meaning=%q", lang, reverse, brief.Meaning)
			}
			if !strings.Contains(brief.Meaning, lang.pick("2 components", "— 2")) {
				t.Errorf("boot curation changed total component count: %q", brief.Meaning)
			}
		}
	}
}

func TestPlainBriefDoesNotBorrowSDKOnlyBootReceiver(t *testing.T) {
	for _, class := range []string{"androidx.work.impl.background.systemalarm.RescheduleReceiver", "com.google.sdk.BootReceiver", "vendor.scheduler.BootReceiver"} {
		brief := buildPlainBrief(ReportView{RecoveredComponents: []RecoveredComponentView{briefBootRow(class, true)}}, "en")
		if strings.Contains(brief.Meaning, "The boot receiver") || strings.Contains(brief.Meaning, class) {
			t.Errorf("SDK-only receiver became application overview claim: %q", brief.Meaning)
		}
	}
}

func TestPlainBriefLegacyComponentSkipsSDKBootReceiver(t *testing.T) {
	const class = "androidx.work.impl.background.systemalarm.RescheduleReceiver"
	row := briefBootRow(class, true)
	item := TypedFindingView{RuleID: finding.RuleRecoveredComponent, EvidenceItems: []finding.Evidence{
		finding.NewEvidence("recovered_component_class", "Definition", class, row.Definition),
		row.Callbacks[0],
		finding.NewEvidence("component_action", "Intent action", row.Actions[0], row.Definition),
	}}
	brief := buildPlainBrief(ReportView{TypedFindings: []TypedFindingView{item}}, "en")
	if strings.Contains(brief.Meaning, "The boot receiver") {
		t.Errorf("legacy SDK record became an app boot receiver: %q", brief.Meaning)
	}
}

func TestPlainBriefBootReceiverMatchesRecoveredComponentScope(t *testing.T) {
	const app = "app.logic.system.radiantmxzafzhmsoymifz"
	const library = "aaa.scheduler.BootReceiver"
	for _, smaliScope := range []bool{false, true} {
		result := types.NewAnalysisResult("fixture.apk")
		for _, class := range []string{library, "androidx.work.impl.background.systemalarm.RescheduleReceiver", app, "app.logic.system.BannerActivityecko"} {
			row := briefBootRow(class, false)
			result.Findings = append(result.Findings, finding.Finding{
				RuleID: finding.RuleRecoveredComponent, Kind: finding.KindInventory, Severity: "info",
				Evidence: []finding.Evidence{
					finding.NewEvidence("manifest_component", "Declaration", "receiver "+class, finding.Location{File: "AndroidManifest.xml", Class: class, Line: 9}),
					finding.NewEvidence("recovered_component_class", "Definition", class, row.Definition),
					row.Callbacks[0],
					finding.NewEvidence("component_action", "Intent action", row.Actions[0], row.Definition),
				},
			})
			if class == library {
				file := &types.FileAnalysis{IsLibrary: !smaliScope}
				if smaliScope {
					file.SmaliClass = &types.SmaliClass{IsLibrary: true}
				}
				result.Files[row.Definition.File] = file
			}
		}
		view := NewViewBuilder(result, DefaultOptions()).Build()
		appCount, libraryCount := recoveredComponentsCounts(view.RecoveredComponents)
		if appCount != 2 || libraryCount != 2 {
			t.Fatalf("unexpected scope counts: application=%d library=%d", appCount, libraryCount)
		}
		if !strings.Contains(view.PlainBrief.Meaning, app) || strings.Contains(view.PlainBrief.Meaning, library) || strings.Contains(view.PlainBrief.Meaning, "androidx.work.") || strings.Contains(view.PlainBrief.Meaning, "BannerActivityecko") {
			t.Fatalf("overview disagrees with component scope: smaliScope=%v meaning=%q", smaliScope, view.PlainBrief.Meaning)
		}
	}
}
