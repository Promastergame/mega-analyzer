package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestSDKCustomTabsAndWorkManagerAreUnscoredInventory(t *testing.T) {
	for _, tc := range []struct {
		rule, path, body string
	}{
		{"phishing_custom_tabs", "smali/androidx/browser/customtabs/CustomTabsIntent$Builder.smali", "invoke-virtual {v0}, Landroidx/browser/customtabs/CustomTabsIntent$Builder;->setToolbarColor(I)V"},
		{"persistence_work_manager", "smali/androidx/work/impl/WorkManagerImpl.smali", "invoke-static {}, Landroidx/work/WorkManager;->getInstance()V\ninvoke-virtual {v0}, Landroidx/work/PeriodicWorkRequest;->build()V"},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			for _, sdk := range []bool{true, false} {
				p := &Pipeline{rulesEngine: loadRulesEngine(), result: types.NewAnalysisResult("")}
				path := tc.path
				if !sdk {
					path = "smali/app/UseSDK.smali"
				}
				file := bankingDispatchFixture(t, p.result, path, ".class public Lfixture/Example;\n.super Ljava/lang/Object;\n.method public run()V\n.locals 1\n"+tc.body+"\nreturn-void\n.end method")
				file.IsLibrary, file.IsAppCode = sdk, !sdk
				found := false
				for _, item := range p.evaluateFileScopedCombos([]string{"android.permission.INTERNET"}) {
					if item.RuleID != tc.rule {
						continue
					}
					found = true
					if sdk && (item.Severity != "info" || item.Score != 0 || item.FindingKind != "inventory") {
						t.Errorf("SDK-only rule remains actionable: %+v", item)
					}
					if !sdk && item.Severity == "info" {
						t.Errorf("app-owned use incorrectly treated as SDK implementation: %+v", item)
					}
				}
				if !found {
					t.Fatalf("sdk=%v fixture did not fire %s", sdk, tc.rule)
				}
			}
		})
	}
}

func TestMediaScreenCaptureConstantIsNotCaptureBehavior(t *testing.T) {
	data := []byte(".class public Lcom/google/android/exoplayer2/MediaMetadata;\n.super Ljava/lang/Object;\n.field public static final SCREEN_CAPTURE:I = 16\n")
	ctx := createDetectorCtx("smali/com/google/android/exoplayer2/MediaMetadata.smali", data, types.FileTypeSmali)
	file := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(data)))
	d := NewAccessibilityAbuseDetector()
	d.Detect(ctx, file)
	for _, item := range file.Matches {
		if strings.Contains(item.Context, "Screen capture") || strings.Contains(item.Pattern, "Screen capture") {
			t.Fatalf("metadata field became screen capture behavior: %+v", item)
		}
	}
	if d.state.screenScrapings != 0 {
		t.Fatalf("metadata constant polluted capture correlation state: %+v", d.state)
	}
}

func TestSDKGoogleServicesReferenceDoesNotCountAsBankingTarget(t *testing.T) {
	for _, target := range []struct {
		pkg  string
		want bool
	}{{"com/google/android/gms", false}, {"com/android/vending", false}, {"com/spotify", false}, {"com/sberbank", true}} {
		data := []byte("invoke-virtual {v0}, Landroid/content/pm/PackageManager;->getInstalledPackages(I)Ljava/util/List;\nconst-string v0, \"" + target.pkg + "\"")
		ctx := createDetectorCtx("app/Targets.smali", data, types.FileTypeSmali)
		file := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(data)))
		d := NewOverlayDetector()
		d.Detect(ctx, file)
		found := false
		for _, item := range file.Matches {
			found = found || strings.Contains(item.Context, "Potential banking app spoofing/overlay")
		}
		if found != target.want {
			t.Errorf("target=%s banking finding=%v, want %v: %+v", target.pkg, found, target.want, file.Matches)
		}
	}
}

func TestSensorsDataReadableNumericIdentifierIsNotMachineGenerated(t *testing.T) {
	if isMachineGeneratedIdentifier("SignUpH5UserIdentityAPI") {
		t.Fatal("readable CamelCase with one digit was treated as random")
	}
	if !isMachineGeneratedIdentifier("Px2cBIQvdBgZJAHLwfziANaXjC") {
		t.Fatal("disordered random token with one digit lost")
	}
	r := types.NewAnalysisResult("")
	r.Files["smali/com/sensorsdata/analytics/android/sdk/SignUpH5UserIdentityAPI.smali"] = &types.FileAnalysis{
		SmaliClass: &types.SmaliClass{Name: "com.sensorsdata.analytics.android.sdk.SignUpH5UserIdentityAPI"},
	}
	if item := machineGeneratedIdentifierFinding(r); item != nil {
		t.Fatalf("SDK name became machine-generated identifier finding: %+v", item)
	}
}
