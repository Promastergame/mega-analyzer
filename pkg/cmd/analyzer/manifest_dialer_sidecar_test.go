package main

import (
	"encoding/json"
	"io"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/fpfilter"
	"mega-analyzer/pkg/internal/manifestaudit"
	"mega-analyzer/pkg/internal/pipeline"
	"mega-analyzer/pkg/internal/types"
)

func nativeDialerFixture(source, class, codes string) finding.Finding {
	loc := finding.Location{File: source, Line: 37, Class: class}
	item := finding.FromLegacy(finding.LegacyInput{RuleID: "manifest.secret_dialer_code", Kind: finding.KindMalware,
		Category: string(types.CategoryManifestCapability), Severity: "medium", Title: "Secret dialer code: " + codes,
		Description: "Declared secret-code receiver; malicious use is not established.", Location: loc,
		EvidenceType: "manifest_secret_dialer_code", Evidence: codes})
	return item
}

func TestManifestDialerSidecarCoverageRequiresReceiverCodesAndOuterManifest(t *testing.T) {
	const first = "*#*#7777#*#*"
	issue := manifestaudit.Issue{ID: "manifest.secret_dialer_code", Component: ".Secret", Payload: first}
	root := testutil.TempDir(t)
	for _, tc := range []struct {
		name, source, class, codes string
		want                       bool
	}{
		{"same receiver code", "AndroidManifest.xml", ".Secret", first, true},
		{"expanded receiver", "AndroidManifest.xml", "fixture.app.Secret", first, true},
		{"descriptor receiver", "AndroidManifest.xml", "Lfixture/app/Secret;", first, true},
		{"absolute outer manifest", filepath.Join(root, "AndroidManifest.xml"), ".Secret", first, true},
		{"different receiver", "AndroidManifest.xml", ".Other", first, false},
		{"different code", "AndroidManifest.xml", ".Secret", "*#*#8888#*#*", false},
		{"nested manifest", "recovered_code/other.apk!/AndroidManifest.xml", ".Secret", first, false},
		{"other target", filepath.Join(testutil.TempDir(t), "AndroidManifest.xml"), ".Secret", first, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := types.NewAnalysisResult(root)
			result.AppPackage = "fixture.app"
			result.Findings = []finding.Finding{nativeDialerFixture(tc.source, tc.class, tc.codes)}
			if got := manifestRoleCoveredByNative(result, issue); got != tc.want {
				t.Fatalf("coverage=%v want=%v", got, tc.want)
			}
			if got := manifestRoleCoveredByNative(moduleResultView(result), issue); got != tc.want {
				t.Fatalf("module view coverage=%v want=%v", got, tc.want)
			}
		})
	}
	result := types.NewAnalysisResult(root)
	result.Findings = []finding.Finding{nativeDialerFixture("AndroidManifest.xml", ".Secret", first)}
	issue.Payload += "\n*#*#8888#*#*"
	if manifestRoleCoveredByNative(result, issue) || manifestRoleCoveredByNative(nil, issue) {
		t.Fatal("partial or missing native finding suppressed a distinct dialer code")
	}
}

func TestManifestDialerSidecarRetainsDistinctReceiverAndStandaloneAudit(t *testing.T) {
	target, output := testutil.TempDir(t), testutil.TempDir(t)
	const manifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app"><application>
<receiver android:name=".Secret"><intent-filter><action android:name="android.provider.Telephony.SECRET_CODE"/><data android:scheme="android_secret_code" android:host="7777"/></intent-filter></receiver>
<receiver android:name=".Other"><intent-filter><action android:name="android.provider.Telephony.SECRET_CODE"/><data android:scheme="android_secret_code" android:host="8888"/></intent-filter></receiver>
</application></manifest>`
	if err := os.WriteFile(filepath.Join(target, "AndroidManifest.xml"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	result := types.NewAnalysisResult(target)
	result.AppPackage = "fixture.app"
	result.Findings = []finding.Finding{nativeDialerFixture("AndroidManifest.xml", ".Secret", "*#*#7777#*#*")}
	app := NewApp()
	app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
	app.runManifestAudit(result, target, output, nil)
	var projected []types.ArtifactFinding
	for _, item := range result.ArtifactFindings {
		if strings.HasPrefix(item.Reason, "[manifest.secret_dialer_code]") {
			projected = append(projected, item)
		}
	}
	if len(projected) != 1 || projected[0].Payload != "*#*#8888#*#*" || len(projected[0].Evidence) != 1 || projected[0].Evidence[0].Location.Class != ".Other" {
		t.Fatalf("sidecar dropped a distinct receiver or repeated a precise one: %+v", projected)
	}
	data, err := os.ReadFile(filepath.Join(output, "manifest_audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	var audit manifestaudit.Report
	if err := json.Unmarshal(data, &audit); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, issue := range audit.Issues {
		if issue.ID == "manifest.secret_dialer_code" {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("standalone audit lost native-covered issue: %+v", audit.Issues)
	}
	pipeline.RefreshTypedFindings(result)
	count, precise := 0, false
	for _, item := range result.Findings {
		if strings.Contains(item.RuleID, "secret_dialer_code") {
			count++
			if item.RuleID != "manifest.secret_dialer_code" || item.Kind != finding.KindMalware || item.Severity != "medium" {
				t.Fatalf("dialer has duplicated ID or observation kind: %+v", item)
			}
			precise = precise || item.Locations[0].Line == 37 && item.Locations[0].Class == ".Secret"
		}
	}
	if count != 2 || !precise {
		t.Fatalf("canonical receiver evidence not retained: count=%d precise=%v", count, precise)
	}
}

func TestManifestDialerPipelineAndSidecarKeepOnePreciseMediumFinding(t *testing.T) {
	target, output := testutil.TempDir(t), testutil.TempDir(t)
	content := []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app">
<application>
` + strings.Repeat("\n", 1933) + `<receiver android:name=".Secret"><intent-filter><action android:name="android.provider.Telephony.SECRET_CODE"/><data android:scheme="android_secret_code" android:host="7777"/></intent-filter></receiver>
</application></manifest>`)
	if err := os.WriteFile(filepath.Join(target, "AndroidManifest.xml"), content, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := &pipeline.FileDetectContext{Path: "AndroidManifest.xml", FileType: types.FileTypeXML,
		Content: content, LineOffsets: types.NewLineOffsets(content)}
	analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(content)))
	pipeline.NewVulnManifestDetector().Detect(ctx, analysis)
	classifier := fpfilter.NewClassifier(nil, nil)
	var classified []types.ClassifiedFinding
	for i := range analysis.Matches {
		classified = append(classified, classifier.Classify(&analysis.Matches[i], ctx.Path))
	}
	filtered := fpfilter.NewSuppressionEngine(nil).Process(classified)
	analysis.Matches = nil
	for _, item := range filtered.ClassifiedFindings {
		analysis.Matches = append(analysis.Matches, *item.Original)
	}
	result := types.NewAnalysisResult(target)
	result.AppPackage = "fixture.app"
	result.Files[ctx.Path] = analysis
	pipeline.RefreshTypedFindings(result)
	app := NewApp()
	app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
	local := moduleResultView(result)
	app.runManifestAudit(local, target, output, nil)
	result.ArtifactFindings = append(result.ArtifactFindings, local.ArtifactFindings...)
	for refresh := 0; refresh < 2; refresh++ {
		pipeline.RefreshTypedFindings(result)
		count := 0
		for _, item := range result.Findings {
			if !strings.Contains(item.RuleID, "secret_dialer_code") {
				continue
			}
			count++
			if item.RuleID != "manifest.secret_dialer_code" || item.Kind != finding.KindMalware || item.Severity != "medium" ||
				len(item.Locations) != 1 || item.Locations[0].File != "AndroidManifest.xml" || item.Locations[0].Line != 1936 ||
				len(item.Evidence) != 1 || item.Evidence[0].Snippet != "*#*#7777#*#*" {
				t.Fatalf("refresh %d lost precise primary dialer finding: %+v", refresh, item)
			}
		}
		if count != 1 {
			t.Fatalf("refresh %d: got %d dialer findings, want one", refresh, count)
		}
	}
}
