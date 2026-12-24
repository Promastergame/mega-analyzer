package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestNormalLifecyclePermissionDoesNotCarryHighRiskLabel(t *testing.T) {
	ctx, analysis := manifestTestCtx("AndroidManifest.xml", `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app">
  <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED"/>
  <uses-permission android:name="android.permission.FOREGROUND_SERVICE"/>
  <application/>
</manifest>`)
	NewManifestInfoDetector().Detect(ctx, analysis)
	for _, permission := range []string{"android.permission.RECEIVE_BOOT_COMPLETED", "android.permission.FOREGROUND_SERVICE"} {
		match := findMatchByPattern(analysis.Matches, permission)
		if match == nil || match.Context != "Normal permission declaration" || match.Metadata["protection_level"] != "normal" || match.Metadata["grant_status"] != "not_established" || match.IsCritical {
			t.Fatalf("normal lifecycle declaration was promoted to high risk: %+v", match)
		}
		if item := typedFindingFromMatch(*match, ""); item.Kind != finding.KindInventory || len(item.CWE) != 0 {
			t.Fatalf("normal declaration became an actionable defect: %+v", item)
		}
	}
}

func TestManifestSMSBootObservationRequiresActualReceiverFilters(t *testing.T) {
	base := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app">
  <uses-permission android:name="android.permission.RECEIVE_SMS"/>
  <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED"/>
  <application>
    <receiver android:name=".Sms"><intent-filter><action android:name="android.provider.Telephony.SMS_RECEIVED"/></intent-filter></receiver>
    <receiver android:name=".Boot"><intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter></receiver>
  </application>
</manifest>`
	for _, tc := range []struct {
		name, xml string
		want      bool
	}{
		{"declared_filters", base, true},
		{"no_sms_filter", strings.ReplaceAll(base, "android.provider.Telephony.SMS_RECEIVED", "fixture.app.NOT_SMS_RECEIVED"), false},
		{"no_boot_filter", strings.ReplaceAll(base, "android.intent.action.BOOT_COMPLETED", "fixture.app.NOT_BOOT_COMPLETED"), false},
		{"no_receive_permission", strings.ReplaceAll(base, "android.permission.RECEIVE_SMS", "fixture.permission.RECEIVE_SMS"), false},
		{"disabled_receiver", strings.ReplaceAll(base, `<receiver android:name=".Sms">`, `<receiver android:name=".Sms" android:enabled="false">`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, analysis := manifestTestCtx("AndroidManifest.xml", tc.xml)
			NewVulnManifestDetector().Detect(ctx, analysis)
			var matches []types.Match
			for _, match := range analysis.Matches {
				if match.Metadata["rule_id"] == "manifest.sms_boot_receiver_declarations" {
					matches = append(matches, match)
				}
			}
			if (len(matches) == 1) != tc.want || len(matches) > 1 {
				t.Fatalf("receiver declaration conditions ignored: %+v", matches)
			}
			if !tc.want {
				return
			}
			match := matches[0]
			item := typedFindingFromMatch(match, "")
			if match.Severity != types.SeverityInfo || match.IsCritical || match.Category != types.CategoryManifestCapability || item.Kind != finding.KindInventory || len(item.CWE) != 0 {
				t.Fatalf("receiver declaration was claimed as SMS execution: %+v", item)
			}
			if match.Metadata["sms_receivers"] != ".Sms" || match.Metadata["boot_receivers"] != ".Boot" || len(match.Explanation.Conditions) != 4 {
				t.Fatalf("structured receiver/permission evidence was omitted: %+v", match)
			}
		})
	}
}

func TestManifestSystemLikeNamespaceDifferenceIsNeutralAndScoped(t *testing.T) {
	for _, tc := range []struct {
		pkg, component string
		want           bool
	}{
		{"fixture.app", "com.android.email.Main", true},
		{"fixture.app", "com.android.wapex.frame.Receiver", true},
		{"com.android.email", "com.android.email.Main", false},
		{"fixture.app", "androidx.core.Widget", false},
		{"fixture.app", "com.thirdparty.LibraryActivity", false},
		{"fixture.app", ".Main", false},
	} {
		xml := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="` + tc.pkg + `"><application><activity android:name="` + tc.component + `"/></application></manifest>`
		ctx, analysis := manifestTestCtx("AndroidManifest.xml", xml)
		NewVulnManifestDetector().Detect(ctx, analysis)
		var observation *types.Match
		for i := range analysis.Matches {
			if analysis.Matches[i].Metadata["rule_id"] == "manifest.system_like_component_namespaces" {
				observation = &analysis.Matches[i]
			}
		}
		if (observation != nil) != tc.want {
			t.Fatalf("package=%s component=%s: namespace observation scope incorrect: %+v", tc.pkg, tc.component, observation)
		}
		if observation != nil {
			item := typedFindingFromMatch(*observation, "")
			if observation.Severity != types.SeverityInfo || item.Kind != finding.KindInventory || len(item.CWE) != 0 || !strings.Contains(strings.Join(item.Explanation.Limitations, " "), "does not establish impersonation") {
				t.Fatalf("namespace difference was presented as masquerading proof: %+v", item)
			}
		}
	}
}
