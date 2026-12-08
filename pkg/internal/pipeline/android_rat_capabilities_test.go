package pipeline

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

const ratAccessibilityFixture = `.class public Lapp/Control;
.super Landroid/accessibilityservice/AccessibilityService;
.method public control()V
invoke-virtual {p0, v0, v1, v2}, Landroid/accessibilityservice/AccessibilityService;->dispatchGesture(Landroid/accessibilityservice/GestureDescription;Landroid/accessibilityservice/AccessibilityService$GestureResultCallback;Landroid/os/Handler;)Z
invoke-virtual {p0}, Landroid/accessibilityservice/AccessibilityService;->getRootInActiveWindow()Landroid/view/accessibility/AccessibilityNodeInfo;
invoke-virtual {p0, v0}, Landroid/accessibilityservice/AccessibilityService;->performGlobalAction(I)Z
new-instance v4, Landroid/view/WindowManager$LayoutParams;
const/4 v5, -1
const/4 v6, -1
const/16 v7, 2032
const/4 v8, 0
const/4 v9, -3
invoke-direct/range {v4 .. v9}, Landroid/view/WindowManager$LayoutParams;-><init>(IIIII)V
invoke-interface {v0, v1, v4}, Landroid/view/ViewManager;->addView(Landroid/view/View;Landroid/view/ViewGroup$LayoutParams;)V
return-void
.end method`

const ratProjectionFixture = `.class public Lapp/Capture$Runner;
.super Ljava/lang/Object;
.method public run()V
invoke-virtual {v0}, Landroid/media/ImageReader;->getSurface()Landroid/view/Surface;
move-result-object v6
invoke-virtual/range {v0 .. v8}, Landroid/media/projection/MediaProjection;->createVirtualDisplay(Ljava/lang/String;IIIILandroid/view/Surface;Landroid/hardware/display/VirtualDisplay$Callback;Landroid/os/Handler;)Landroid/hardware/display/VirtualDisplay;
return-void
.end method`

func ratCapabilityResult(t *testing.T) *types.AnalysisResult {
	t.Helper()
	r := types.NewAnalysisResult(t.TempDir())
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{Path: "AndroidManifest.xml", XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application><service android:name=".Control" android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"/></application></manifest>`}}
	controlTestFile(t, r, "Control.smali", ratAccessibilityFixture)
	controlTestFile(t, r, "Capture.smali", `.class public Lapp/Capture;
.super Ljava/lang/Object;
.method public start()V
return-void
.end method`)
	controlTestFile(t, r, "Capture$Runner.smali", ratProjectionFixture)
	controlTestFile(t, r, "Controller.smali", `.class public Lapp/Controller;
.super Ljava/lang/Object;
.method public dispatch()V
invoke-virtual {v0}, Lapp/Control;->control()V
invoke-virtual {v1}, Lapp/Capture;->start()V
return-void
.end method`)
	return r
}

func ratCapabilityRules(r *types.AnalysisResult) map[string]finding.Finding {
	out := map[string]finding.Finding{}
	for _, item := range androidRATCapabilityFindings(r) {
		out[item.RuleID] = item
	}
	return out
}

func TestRATCapabilitiesRequireDeclaredControlServiceAndResolvedOverlay(t *testing.T) {
	const rule = "android.rat.accessibility_control_overlay"
	for _, tc := range []struct{ name, old, new string }{
		{"not_service", "Landroid/accessibilityservice/AccessibilityService;\n.method", "Ljava/lang/Object;\n.method"},
		{"no_gesture", "->dispatchGesture(", "->unrelated("},
		{"no_active_window", "->getRootInActiveWindow()", "->unrelated()"},
		{"no_global_action", "->performGlobalAction(I)", "->unrelated(I)"},
		{"ordinary_window", "const/16 v7, 2032", "const/16 v7, 1"},
		{"unknown_window", "const/16 v7, 2032", "iget v7, p0, Lapp/Control;->windowType:I"},
		{"different_layout", "{v0, v1, v4}, Landroid/view/ViewManager;->addView", "{v0, v1, v3}, Landroid/view/ViewManager;->addView"},
		{"mutated_type", "invoke-interface {v0, v1, v4}", "iput v8, v4, Landroid/view/WindowManager$LayoutParams;->type:I\ninvoke-interface {v0, v1, v4}"},
		{"escaped_layout", "invoke-interface {v0, v1, v4}", "invoke-static {v4}, Lapp/Mutation;->change(Landroid/view/WindowManager$LayoutParams;)V\ninvoke-interface {v0, v1, v4}"},
		{"branch_separates", "invoke-interface {v0, v1, v4}", ":separate_block\ninvoke-interface {v0, v1, v4}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := ratCapabilityResult(t)
			controlTestFile(t, r, "Control.smali", strings.ReplaceAll(ratAccessibilityFixture, tc.old, tc.new))
			if item, exists := ratCapabilityRules(r)[rule]; exists {
				t.Fatalf("incomplete control/overlay evidence became HIGH: %+v", item)
			}
		})
	}
	for _, tc := range []struct{ name, old, new string }{
		{"no_binding", "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.INTERNET"},
		{"undeclared", ".Control", ".Other"},
		{"disabled", "<service ", "<service android:enabled=\"false\" "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := ratCapabilityResult(t)
			r.Files["AndroidManifest.xml"].XMLData.ManifestSource = strings.ReplaceAll(r.Files["AndroidManifest.xml"].XMLData.ManifestSource, tc.old, tc.new)
			if _, exists := ratCapabilityRules(r)[rule]; exists {
				t.Fatal("absent/disabled service or missing binding became HIGH")
			}
		})
	}
	r := ratCapabilityResult(t)
	item, exists := ratCapabilityRules(r)[rule]
	if !exists || item.Kind != finding.KindMalware || item.Severity != "high" || len(item.Evidence) < 6 {
		t.Fatalf("resolved capability lost: %+v", item)
	}
	r.Findings = []finding.Finding{item}
	profile := rating.ComputeResultProfile(r)
	if profile.Scores == nil || profile.Scores.Malware == 0 || profile.Scores.Malware > 80 {
		t.Fatalf("HIGH composite must contribute without bypassing CRITICAL evidence gate: %+v", profile)
	}
}

func TestRATProjectionRequiresControllerLinkAndSameSurface(t *testing.T) {
	const rule = "android.rat.accessibility_media_projection"
	r := ratCapabilityResult(t)
	if item, exists := ratCapabilityRules(r)[rule]; !exists || item.Kind != finding.KindMalware || item.Severity != "high" || len(item.Evidence) < 10 {
		t.Fatalf("linked screen control/capture was lost: %+v", item)
	}
	for _, tc := range []struct{ name, old, new string }{
		{"wrong_surface", "move-result-object v6", "move-result-object v7"},
		{"clobbered_surface", "invoke-virtual/range {v0 .. v8}", "const/4 v6, 0\ninvoke-virtual/range {v0 .. v8}"},
		{"no_projection", "->createVirtualDisplay(", "->unrelated("},
		{"no_surface", "->getSurface()", "->unrelated()"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := ratCapabilityResult(t)
			controlTestFile(t, r, "Capture$Runner.smali", strings.ReplaceAll(ratProjectionFixture, tc.old, tc.new))
			if _, exists := ratCapabilityRules(r)[rule]; exists {
				t.Fatal("unproven screen capture became a HIGH composite")
			}
		})
	}
	t.Run("no_common_caller", func(t *testing.T) {
		r := ratCapabilityResult(t)
		delete(r.Files, "Controller.smali")
		if _, exists := ratCapabilityRules(r)[rule]; exists {
			t.Fatal("unrelated projection and accessibility classes were correlated")
		}
	})
	t.Run("sdk_projection", func(t *testing.T) {
		r := ratCapabilityResult(t)
		r.Files["Capture$Runner.smali"].IsLibrary = true
		if _, exists := ratCapabilityRules(r)[rule]; exists {
			t.Fatal("SDK code donated projection capability")
		}
	})
	t.Run("projection_from_independent_apk", func(t *testing.T) {
		r := ratCapabilityResult(t)
		file := r.Files["Capture$Runner.smali"]
		delete(r.Files, "Capture$Runner.smali")
		file.Hash = strings.Repeat("c", 64)
		file.Path = "assets/helper.apk!/classes.dex#code/app/Capture$Runner.smali"
		r.Files[file.Path] = file
		r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
			{Kind: "apk", SHA256: strings.Repeat("d", 64), Metadata: map[string]string{"source_path": "assets/helper.apk"}},
			{Kind: "dex", SHA256: file.Hash, Metadata: map[string]string{"parent_sha256": strings.Repeat("d", 64), "source_path": "assets/helper.apk!/classes.dex"}},
		}}
		if _, exists := ratCapabilityRules(r)[rule]; exists {
			t.Fatal("an independent embedded APK donated projection capability")
		}
	})
}

func TestRATCapabilitiesRecoveredOwnershipBoundaries(t *testing.T) {
	const rule = "android.rat.accessibility_media_projection"
	for _, verified := range []bool{false, true} {
		r := ratCapabilityResult(t)
		for _, path := range []string{"Control.smali", "Capture.smali", "Capture$Runner.smali", "Controller.smali"} {
			file := r.Files[path]
			delete(r.Files, path)
			hash := strings.Repeat("a", 64)
			if path != "Control.smali" {
				hash = strings.Repeat("b", 64)
			}
			file.Hash = hash
			file.Path = "recovered_code/" + hash + ".dex#code/" + path
			r.Files[file.Path] = file
		}
		if verified {
			r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
				{Kind: "dex", SHA256: strings.Repeat("a", 64), Status: "verified", Metadata: map[string]string{"source_path": "assets/stage (AES-decrypted)#offset=0xc"}},
				{Kind: "dex", SHA256: strings.Repeat("b", 64), Status: "verified", Metadata: map[string]string{"source_path": "assets/stage (AES-decrypted)#offset=0x1000"}},
			}}
		}
		_, exists := ratCapabilityRules(r)[rule]
		if exists != verified {
			t.Fatalf("verified=%t, linked composite=%t; unknown recovered code must remain isolated", verified, exists)
		}
	}
}

func TestRATCapabilitiesManyUnlinkedServices(t *testing.T) {
	// The input deliberately contains a valid projection helper, so a missing
	// common caller exercises indexed joining rather than an empty-map exit.
	// Many valid controls must not multiply whole-program invocation walks.
	r := ratCapabilityResult(t)
	delete(r.Files, "Controller.smali")
	base := *r.Files["Control.smali"]
	delete(r.Files, "Control.smali")
	const count = 256
	var declarations strings.Builder
	for i := 0; i < count; i++ {
		name := fmt.Sprintf("app.Control%04d", i)
		class := *base.SmaliClass
		class.Name = name
		file := base
		file.SmaliClass = &class
		file.Path = fmt.Sprintf("Control%04d.smali", i)
		r.Files[file.Path] = &file
		fmt.Fprintf(&declarations, `<service android:name="%s" android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"/>`, name)
	}
	r.Files["AndroidManifest.xml"].XMLData.ManifestSource = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application>` + declarations.String() + `</application></manifest>`
	items := androidRATCapabilityFindings(r)
	if len(items) != count {
		t.Fatalf("%d controls with no common caller produced %d findings", count, len(items))
	}
	for _, item := range items {
		if item.RuleID != "android.rat.accessibility_control_overlay" {
			t.Fatalf("unconnected projection was promoted: %+v", item)
		}
	}
}

func TestRATCommonCallerKeepsFirstMethodAndLastWitness(t *testing.T) {
	r := ratCapabilityResult(t)
	first := controlTestFile(t, r, "0-first.smali", `.class public Lapp/First;
.super Ljava/lang/Object;
.method public first()V
invoke-virtual {v0}, Lapp/Control;->control()V
invoke-virtual {v1}, Lapp/Capture;->start()V
invoke-virtual {v2}, Lapp/Control;->control()V
return-void
.end method`)
	var expectedLine int
	for _, call := range first.SmaliClass.Methods[0].Invokes {
		if call.Class == "app.Control" || call.Class == "Lapp/Control;" {
			expectedLine = call.Line
		}
	}
	if expectedLine == 0 {
		t.Fatal("fixture did not parse the duplicate service calls")
	}
	item, exists := ratCapabilityRules(r)["android.rat.accessibility_media_projection"]
	if !exists {
		t.Fatal("common caller was not correlated")
	}
	found := false
	for _, evidence := range item.Evidence {
		if evidence.Location.File == "0-first.smali" && strings.Contains(evidence.Snippet, "->control()V") {
			found = true
			if evidence.Location.Line != expectedLine {
				t.Fatalf("service witness line=%d, want final call line=%d", evidence.Location.Line, expectedLine)
			}
		}
		if evidence.Location.File == "Controller.smali" {
			t.Fatal("later controller replaced the first eligible caller")
		}
	}
	if !found {
		t.Fatal("first eligible method's service call was not retained")
	}
}

func TestRATCapabilitiesRealRecoveredReport(t *testing.T) {
	path := os.Getenv("MEGA_RAT_REPORT_JSON")
	if path == "" {
		t.Skip("set MEGA_RAT_REPORT_JSON to the saved full report")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var r types.AnalysisResult
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	// The original scan's temporary manifest no longer exists when a JSON
	// report is reopened. Supply the known declaration only for this replay
	// fixture; the real pipeline reads the manifest from its extraction root.
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{Path: "AndroidManifest.xml", XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app.logic.system"><application><service android:name=".meteoracynyiol" android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"/></application></manifest>`}}
	rules := ratCapabilityRules(&r)
	for _, rule := range []string{"android.rat.accessibility_control_overlay", "android.rat.accessibility_media_projection"} {
		if item, exists := rules[rule]; !exists || item.Severity != "high" || item.Kind != finding.KindMalware {
			t.Fatalf("sample missing %s: %+v", rule, item)
		}
	}
}
