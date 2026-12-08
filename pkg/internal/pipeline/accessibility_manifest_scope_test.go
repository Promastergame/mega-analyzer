package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

const accessibilityManifestScopeFixture = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app">
<uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>
<uses-permission android:name="android.permission.READ_SMS"/>
<uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES"/>
<application><service android:name=".Service" android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE">
<intent-filter><action android:name="android.accessibilityservice.AccessibilityService"/></intent-filter>
</service></application></manifest>`

func TestAccessibilityManifestSkipsDecoyDuplicates(t *testing.T) {
	detector := NewAccessibilityAbuseDetector()
	for _, scope := range []struct {
		path string
		want int
	}{
		{"AndroidManifest.xml", 5},
		{"xix4js14leb6nap4/AndroidManifest.xml", 0},
		{`xix4js14leb6nap4\AndroidManifest.xml`, 0},
		{"stage.apk!/AndroidManifest.xml", 5},
		{"stage.apk!/decoy/AndroidManifest.xml", 0},
		{"assets/outer.apk!/assets/inner.apk!/AndroidManifest.xml", 5},
	} {
		ctx := createDetectorCtx(scope.path, []byte(accessibilityManifestScopeFixture), types.FileTypeXML)
		analysis := types.NewFileAnalysis(scope.path, types.FileTypeXML, int64(len(ctx.Content)))
		detector.Detect(ctx, analysis)
		if len(analysis.Matches) != scope.want {
			t.Fatalf("%s: got %d accessibility observations, want %d: %+v", scope.path, len(analysis.Matches), scope.want, analysis.Matches)
		}
		for _, match := range analysis.Matches {
			item := typedFindingFromMatch(match, "")
			if !strings.HasPrefix(item.RuleID, "legacy.accessibility_capability.") ||
				len(item.Locations) != 1 || item.Locations[0].File != scope.path {
				t.Fatalf("install-manifest capability lost its rule or source: %+v", item)
			}
		}
	}
}

func TestAccessibilityDecoyManifestDoesNotSeedPermissionState(t *testing.T) {
	detector := NewAccessibilityAbuseDetector()
	decoyPath := "xix4js14leb6nap4/AndroidManifest.xml"
	ctx := createDetectorCtx(decoyPath, []byte(accessibilityManifestScopeFixture), types.FileTypeXML)
	analysis := types.NewFileAnalysis(decoyPath, types.FileTypeXML, int64(len(ctx.Content)))
	detector.Detect(ctx, analysis)
	if signals := detector.GetMLSignals(); signals.HasAccessibilityService || signals.HasSystemAlertWindow ||
		signals.HasSMSPermissions || signals.HasInstallPackages || len(detector.GetThreats()) != 0 {
		t.Fatalf("decoy manifest polluted capability state: %+v", signals)
	}

	ctx = createDetectorCtx("AndroidManifest.xml", []byte(`<manifest><application/></manifest>`), types.FileTypeXML)
	analysis = types.NewFileAnalysis(ctx.Path, types.FileTypeXML, int64(len(ctx.Content)))
	detector.Detect(ctx, analysis)
	if len(analysis.Matches) != 0 {
		t.Fatalf("root manifest inherited decoy declarations: %+v", analysis.Matches)
	}
}

func TestAccessibilityManifestUsesArchiveRelativeScope(t *testing.T) {
	for _, tc := range []struct {
		path, jobPath, relativePath string
		decoy                       bool
	}{
		{path: "./AndroidManifest.xml"},
		{path: `C:\scan\AndroidManifest.xml`, jobPath: "AndroidManifest.xml"},
		{path: `C:\scan\AndroidManifest.xml`, relativePath: "AndroidManifest.xml"},
		{path: `C:\scan\decoy\AndroidManifest.xml`, jobPath: "decoy/AndroidManifest.xml", decoy: true},
	} {
		ctx := &FileDetectContext{Path: tc.path, Job: FileJob{RelPath: tc.jobPath}}
		analysis := &types.FileAnalysis{Path: tc.path, RelPath: tc.relativePath}
		if got := isDecoyAccessibilityManifest(ctx, analysis); got != tc.decoy {
			t.Fatalf("%+v: decoy=%t, want %t", tc, got, tc.decoy)
		}
	}
}
