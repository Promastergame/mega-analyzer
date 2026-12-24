package pipeline

import (
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/manifestaudit"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestManifestDefaultSMSRolePrivateAPKBridge(t *testing.T) {
	path := os.Getenv("MEGA_ANALYZER_SMS_ROLE_APK")
	if path == "" {
		t.Skip("set MEGA_ANALYZER_SMS_ROLE_APK to a private APK with disabled SMS role declarations")
	}
	manifest, err := manifestaudit.LoadManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := createDetectorCtx("AndroidManifest.xml", manifest.XMLBytes, types.FileTypeXML)
	analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(manifest.XMLBytes)))
	NewVulnManifestDetector().Detect(ctx, analysis)
	var role []types.Match
	for _, match := range analysis.Matches {
		if match.Metadata["rule_id"] == "manifest.default_sms_app_role" {
			role = append(role, match)
		}
	}
	if len(role) != 1 || role[0].Metadata["eligibility_status"] != "requires_component_enablement" || role[0].Severity != types.SeverityInfo || role[0].Score != 0 || !strings.Contains(role[0].Metadata["disabled_components"], "LerokageyiActivity_a806") {
		t.Fatalf("private APK disabled role contract lost in pipeline: %+v", role)
	}
	assertSMSRoleSurvivesPipelineFilter(t, ctx, true)
}

func TestManifestDefaultSMSRoleBridge(t *testing.T) {
	content := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example.messaging">
<uses-sdk android:targetSdkVersion="34"/>
<application>
<activity android:name=".LerokageyiActivity_a806" android:exported="true"><intent-filter>
<action android:name="android.intent.action.SENDTO"/>
<data android:scheme="sms"/><data android:scheme="smsto"/><data android:scheme="mms"/><data android:scheme="mmsto"/>
</intent-filter></activity>
<receiver android:name=".Sms" android:exported="true" android:permission="android.permission.BROADCAST_SMS"><intent-filter><action android:name="android.provider.Telephony.SMS_DELIVER"/></intent-filter></receiver>
<receiver android:name=".Mms" android:exported="true" android:permission="android.permission.BROADCAST_WAP_PUSH"><intent-filter><action android:name="android.provider.Telephony.WAP_PUSH_DELIVER"/></intent-filter></receiver>
<service android:name=".Respond" android:exported="true" android:permission="android.permission.SEND_RESPOND_VIA_MESSAGE"><intent-filter><action android:name="android.intent.action.RESPOND_VIA_MESSAGE"/></intent-filter></service>
</application></manifest>`
	for _, tc := range []struct{ complete, disabled bool }{{true, false}, {false, false}, {true, true}} {
		complete := tc.complete
		input := content
		if tc.disabled {
			input = strings.ReplaceAll(input, `android:exported="true"`, `android:exported="true" android:enabled="false"`)
		}
		if !complete {
			input = strings.Replace(input, "android.permission.BROADCAST_WAP_PUSH", "example.UNRELATED", 1)
		}
		ctx := createDetectorCtx("AndroidManifest.xml", []byte(input), types.FileTypeXML)
		analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(input)))
		NewVulnManifestDetector().Detect(ctx, analysis)
		count := 0
		for _, match := range analysis.Matches {
			if match.Metadata["rule_id"] != "manifest.default_sms_app_role" {
				continue
			}
			count++
			if match.Line != 4 || match.Severity != types.SeverityInfo || match.Score != 0 || match.Metadata["grant_status"] != "not_established" {
				t.Errorf("role contract lost source/classification: %+v", match)
			}
			item := typedFindingFromMatch(match, "")
			conditions := 4
			if tc.disabled {
				conditions++
				if match.Metadata["eligibility_status"] != "requires_component_enablement" || !strings.Contains(match.Metadata["disabled_components"], ".Respond") || !strings.Contains(item.Description, "current role eligibility is not established") {
					t.Errorf("disabled role was hidden or presented as currently eligible: %+v", match)
				}
			}
			if item.Kind != finding.KindInventory || item.RuleID != "manifest.default_sms_app_role" || item.Explanation == nil || len(item.Explanation.Conditions) != conditions {
				t.Errorf("typed finding lost contract evidence: %+v", item)
			}
		}
		if complete && count != 1 || !complete && count != 0 {
			t.Errorf("complete=%v: got %d role contract findings", complete, count)
		}
		if complete {
			assertSMSRoleSurvivesPipelineFilter(t, ctx, tc.disabled)
		}
	}
}

func assertSMSRoleSurvivesPipelineFilter(t *testing.T, ctx *FileDetectContext, disabled bool) {
	t.Helper()
	for _, strict := range []bool{false, true} {
		file := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(ctx.Content)))
		NewVulnManifestDetector().Detect(ctx, file)
		// Isolate the contract to measure its risk contribution; other manifest
		// issues have independent severity and should not affect this assertion.
		var role []types.Match
		for _, match := range file.Matches {
			if match.Metadata["rule_id"] == "manifest.default_sms_app_role" {
				role = append(role, match)
			}
		}
		if len(role) != 1 {
			t.Fatalf("fixture did not produce exactly one structural role contract: %+v", role)
		}
		file.Matches = role
		result := types.NewAnalysisResult("fixture.apk")
		result.Files[file.Path] = file
		p := &Pipeline{result: result, config: &config.Config{FPFilter: config.FPFilterConfig{Enabled: true, MinScore: .55, StrictMode: strict}}}
		p.runFPFilter()
		p.buildTypedFindings()
		var typed []finding.Finding
		for _, item := range result.Findings {
			if item.RuleID == "manifest.default_sms_app_role" {
				typed = append(typed, item)
			}
		}
		if strict {
			if len(typed) != 0 || len(result.FPFilterResults.SuppressedFindings) != 1 {
				t.Fatalf("strict filter retained structural inventory: %+v", typed)
			}
			continue
		}
		if len(typed) != 1 || typed[0].Kind != finding.KindInventory || typed[0].Severity != "info" || len(typed[0].Evidence) == 0 || typed[0].Explanation == nil {
			t.Fatalf("FP filter or typed rebuild lost structural SMS inventory: %+v", typed)
		}
		retained := result.FPFilterResults.ClassifiedFindings
		profile := rating.ComputeResultProfile(result)
		if len(retained) != 1 || retained[0].Verdict != types.VerdictObservation || retained[0].OriginalScore != 0 || retained[0].FinalScore != 0 || profile.OverallScore != 0 {
			t.Fatalf("SMS inventory gained a risk score to bypass suppression: %+v profile=%+v", retained, result.RiskProfile)
		}
		if disabled && !strings.Contains(typed[0].Description, "current role eligibility is not established") {
			t.Fatalf("disabled role eligibility limitation lost: %+v", typed[0])
		}
	}
}
