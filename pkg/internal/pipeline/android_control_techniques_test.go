package pipeline

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func controlTestFile(t *testing.T, r *types.AnalysisResult, path, source string) *types.FileAnalysis {
	t.Helper()
	f := &types.FileAnalysis{Path: path, IsAppCode: true, SmaliClass: parseCryptoFixture(t, source)}
	r.Files[path] = f
	return f
}

func controlTestRules(r *types.AnalysisResult) map[string]finding.Finding {
	out := map[string]finding.Finding{}
	for _, f := range androidControlTechniqueFindings(r) {
		out[f.RuleID] = f
	}
	return out
}

const controlGestureFixture = `.class public Lapp/Controller;
.super Ljava/lang/Object;
.method public disable()V
const-string v3, "com.android.systemui:id/lockPatternView"
new-instance v1, Lapp/BiometricDisabler$disableBiometric$1;
invoke-direct {v1}, Lapp/BiometricDisabler$disableBiometric$1;-><init>()V
const/16 v2, 14
:loop
if-ge v0, v2, :done
invoke-virtual {v0, v1, v3, v4}, Landroid/accessibilityservice/AccessibilityService;->dispatchGesture(Landroid/accessibilityservice/GestureDescription;Landroid/accessibilityservice/AccessibilityService$GestureResultCallback;Landroid/os/Handler;)Z
goto :loop
:done
return-void
.end method`

const controlCredentialFixture = `.class public Lapp/Reader;
.super Ljava/lang/Object;
.method public capture()V
const-string v1, "com.android.systemui:id/pinEntry"
invoke-virtual {v0}, Landroid/view/accessibility/AccessibilityNodeInfo;->isPassword()Z
invoke-virtual {v0}, Landroid/view/accessibility/AccessibilityNodeInfo;->getText()Ljava/lang/CharSequence;
return-void
.end method`

func TestControlBiometricNeedsGestureLoopAndCredentialSources(t *testing.T) {
	const rule = "android.collection.biometric_lockout_credential_capture"
	for _, tc := range []struct {
		name, gesture, reader string
		want                  bool
	}{
		{"actual_sources", controlGestureFixture, controlCredentialFixture, true},
		{"name_only", strings.ReplaceAll(controlGestureFixture, "->dispatchGesture(", "->irrelevant("), controlCredentialFixture, false},
		{"single_gesture", strings.ReplaceAll(controlGestureFixture, "if-ge v0, v2, :done", "nop"), controlCredentialFixture, false},
		{"no_capture", controlGestureFixture, strings.ReplaceAll(strings.ReplaceAll(controlCredentialFixture, "->isPassword()", "->hashCode()"), "->getText()", "->toString()"), false},
		{"is_password_without_text", controlGestureFixture, strings.ReplaceAll(controlCredentialFixture, "->getText()", "->toString()"), false},
		{"ordinary_ui", strings.ReplaceAll(controlGestureFixture, "com.android.systemui:id/lockPatternView", "app:id/scribble"), controlCredentialFixture, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult("")
			g := controlTestFile(t, r, "Controller.smali", tc.gesture)
			controlTestFile(t, r, "Reader.smali", tc.reader)
			item, ok := controlTestRules(r)[rule]
			if ok != tc.want {
				t.Fatalf("finding=%v want=%v: %+v", ok, tc.want, item)
			}
			if tc.want && (item.Kind != finding.KindMalware || len(item.Evidence) < 5 || item.Explanation == nil) {
				t.Fatalf("lost bounded supporting evidence: %+v", item)
			}
			if tc.want && !hasBankingBehaviorSources(g) {
				t.Fatal("quiet source would be discarded")
			}
		})
	}
	r := types.NewAnalysisResult("")
	controlTestFile(t, r, "Controller.smali", controlGestureFixture)
	f := controlTestFile(t, r, "assets/child.apk!/smali/Reader.smali", controlCredentialFixture)
	if _, ok := controlTestRules(r)[rule]; ok {
		t.Fatal("embedded app donated credential behavior")
	}
	delete(r.Files, f.Path)
	f = controlTestFile(t, r, "Reader.smali", controlCredentialFixture)
	f.IsLibrary = true
	if _, ok := controlTestRules(r)[rule]; ok {
		t.Fatal("SDK donated credential behavior")
	}
}

func TestControlBiometricRetryInventoryDoesNotAssertCredentialRead(t *testing.T) {
	r := types.NewAnalysisResult("")
	controlTestFile(t, r, "Controller.smali", controlGestureFixture)
	controlTestFile(t, r, "Reader.smali", strings.ReplaceAll(controlCredentialFixture, "->getText()", "->toString()"))
	rules := controlTestRules(r)
	if _, ok := rules["android.collection.biometric_lockout_credential_capture"]; ok {
		t.Fatal("isPassword() is a predicate, not credential reading")
	}
	item := rules["android.control.biometric_lockout_gesture_retry"]
	if item.Kind != finding.KindInventory || item.Severity != "info" || len(item.Evidence) < 3 || !strings.Contains(item.Description, "credential reading are not established") {
		t.Fatalf("missing bounded retry observation: %+v", item)
	}
}

const controlAliasManifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application>
<activity-alias android:name=".AliasA" android:targetActivity=".Main"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity-alias>
<activity-alias android:name=".AliasB" android:targetActivity=".Main"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity-alias>
</application></manifest>`

func TestControlLauncherNeedsDeclaredAliasAndCallInSameMethod(t *testing.T) {
	const rule = "android.evasion.launcher_alias_switching"
	source := `.class public Lapp/Icons;
.super Ljava/lang/Object;
.method public switchIcon()V
new-instance v1, Landroid/content/ComponentName;
const-class v4, Lapp/AliasA;
invoke-direct {v1,p0,v4}, Landroid/content/ComponentName;-><init>(Landroid/content/Context;Ljava/lang/Class;)V
const/4 v2, 2
const/4 v3, 1
invoke-virtual {v0,v1,v2,v3}, Landroid/content/pm/PackageManager;->setComponentEnabledSetting(Landroid/content/ComponentName;II)V
return-void
.end method`
	for _, tc := range []struct {
		name, src string
		want      bool
	}{{"linked", source, true}, {"unrelated_component", strings.ReplaceAll(source, "Lapp/AliasA;", "Lapp/Unrelated;"), false}, {"metadata_only", strings.ReplaceAll(source, "->setComponentEnabledSetting(", "->getComponentEnabledSetting("), false}} {
		t.Run(tc.name, func(t *testing.T) {
			r := bankingRegressionResult(controlAliasManifest)
			controlTestFile(t, r, "Icons.smali", tc.src)
			item, ok := controlTestRules(r)[rule]
			if ok != tc.want {
				t.Fatalf("finding=%v want=%v: %+v", ok, tc.want, item)
			}
			if ok && (item.Kind != finding.KindInventory || item.Severity != "info") {
				t.Fatalf("legitimate alternate icon is not malware alone: %+v", item)
			}
		})
	}
}

func TestControlSPAKE2NeedsActualADBProtocolAndTLSCaller(t *testing.T) {
	source := `.class public Lapp/Pair;
.super Ljava/lang/Object;
.method public pair()V
const-string v1, "adb pair client\u0000"
const-string v2, "adb pair server\u0000"
invoke-direct {v0,v1,v2}, Lio/github/muntashirakon/crypto/spake2/Spake2Context;-><init>([B[B)V
invoke-virtual {v3}, Ljavax/net/ssl/SSLSocket;->startHandshake()V
return-void
.end method`
	for _, tc := range []struct {
		name, src string
		want      bool
	}{{"adb", source, true}, {"ordinary_spake", strings.ReplaceAll(source, "adb pair ", "chat pair "), false}, {"no_tls", strings.ReplaceAll(source, "->startHandshake()", "->close()"), false}} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult("")
			controlTestFile(t, r, "Pair.smali", tc.src)
			item, ok := controlTestRules(r)["android.control.wireless_adb_spake2_tls_pairing"]
			if ok != tc.want {
				t.Fatalf("finding=%v want=%v: %+v", ok, tc.want, item)
			}
			if ok && item.Kind != finding.KindInventory {
				t.Fatal("pairing is a dual-use capability")
			}
		})
	}
}

func TestControlSPAKE2EscalatesOnlyWhenAccessibilityCallPathIsLinked(t *testing.T) {
	const pairSource = `.class public Lapp/Pair;
.super Ljava/lang/Object;
.method public pair()V
const-string v1, "adb pair client\u0000"
const-string v2, "adb pair server\u0000"
invoke-direct {v0,v1,v2}, Lio/github/muntashirakon/crypto/spake2/Spake2Context;-><init>([B[B)V
invoke-virtual {v3}, Ljavax/net/ssl/SSLSocket;->startHandshake()V
return-void
.end method`
	const accessibilityCaller = `.class public Lapp/Setup;
.super Ljava/lang/Object;
.method public start(Landroid/accessibilityservice/AccessibilityService;)V
invoke-virtual {p1}, Landroid/accessibilityservice/AccessibilityService;->getRootInActiveWindow()Landroid/view/accessibility/AccessibilityNodeInfo;
move-result-object v0
const/16 v1, 0x10
invoke-virtual {v0,v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(I)Z
invoke-static {}, Lapp/Pair;->pair()V
return-void
.end method`
	target := "Lapp/Pair;->pair()V"
	caller := "Lapp/Setup;->start(Landroid/accessibilityservice/AccessibilityService;)V"
	for _, tc := range []struct {
		name       string
		linked     bool
		withAction bool
		wantHigh   bool
	}{
		{"reachable_with_accessibility_node_action", true, true, true},
		{"no_call_path", false, true, false},
		{"accessibility_read_without_action", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult("")
			controlTestFile(t, r, "Pair.smali", pairSource)
			callerSource := accessibilityCaller
			if !tc.withAction {
				callerSource = strings.Replace(callerSource, "invoke-virtual {v0,v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(I)Z", "invoke-virtual {v0}, Landroid/view/accessibility/AccessibilityNodeInfo;->getText()Ljava/lang/CharSequence;", 1)
			}
			controlTestFile(t, r, "Setup.smali", callerSource)
			if tc.linked {
				r.CallGraph = &types.CallGraph{Nodes: map[string]*types.MethodNode{
					target: {FullName: target, Class: "app.Pair", Method: "pair", CalledBy: []string{caller}},
					caller: {FullName: caller, Class: "app.Setup", Method: "start"},
				}}
			}
			item, ok := controlTestRules(r)["android.control.wireless_adb_spake2_tls_pairing"]
			if !ok {
				t.Fatal("SPAKE2/TLS/ADB pairing inventory missing")
			}
			if got := item.Severity == "high" && item.Kind == finding.KindMalware; got != tc.wantHigh {
				t.Fatalf("high accessibility pairing=%v want=%v: %+v", got, tc.wantHigh, item)
			}
		})
	}
}

func controlAliasMasqueradeManifest(count int, chromeLabel string) string {
	var b strings.Builder
	b.WriteString(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application>`)
	for i := 0; i < count; i++ {
		label := fmt.Sprintf("Alternate %d", i)
		name := fmt.Sprintf(".Alias%d", i)
		if i == 0 {
			label = chromeLabel
			name = ".AliasChrome"
		}
		fmt.Fprintf(&b, `<activity-alias android:name="%s" android:targetActivity=".Main" android:icon="@drawable/icon%d" android:label="%s"><intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter></activity-alias>`, name, i, label)
	}
	b.WriteString(`</application></manifest>`)
	return b.String()
}

func TestControlAliasMasqueradeEscalationNeedsLargeHiddenDecoySetAndResolvedSwitch(t *testing.T) {
	switchSource := strings.ReplaceAll(controlIdentityFixture, "AliasA", "AliasChrome")
	for _, tc := range []struct {
		name        string
		count       int
		label       string
		switchDecoy bool
		resolve     bool
		wantFinding bool
		wantHigh    bool
	}{
		{"large_invisible_chrome_decoy", 13, "⠀Chrome⠀", true, true, true, true},
		{"few_aliases", 7, "⠀Chrome⠀", true, true, true, false},
		{"visible_chrome_label", 13, "Chrome", true, true, true, false},
		{"large_set_decoy_not_targeted_by_resolved_component", 13, "⠀Chrome⠀", false, true, true, true},
		{"no_resolved_switch", 13, "⠀Chrome⠀", true, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manifest := controlAliasMasqueradeManifest(tc.count, tc.label)
			source := switchSource
			if !tc.switchDecoy {
				source = strings.ReplaceAll(source, "AliasChrome", "Alias1")
			}
			if !tc.resolve {
				source = strings.ReplaceAll(source, "setComponentEnabledSetting", "getComponentEnabledSetting")
			}
			r := bankingRegressionResult(manifest)
			controlTestFile(t, r, "Icons.smali", source)
			item, ok := controlTestRules(r)["android.evasion.activity_alias_identity_switching"]
			if ok != tc.wantFinding {
				t.Fatalf("identity switching finding=%v want=%v: %+v", ok, tc.wantFinding, item)
			}
			if !ok {
				return
			}
			gotHigh := item.Severity == "high" && item.Kind == finding.KindMalware
			if gotHigh != tc.wantHigh {
				t.Fatalf("high alias masquerading=%v want=%v: %+v", gotHigh, tc.wantHigh, item)
			}
			if tc.wantHigh && !strings.Contains(item.Description, "launcher visibility") {
				t.Fatalf("high finding must retain visibility limitation: %+v", item)
			}
		})
	}
}

func controlTestPCM() []byte {
	b := make([]byte, 60)
	copy(b, "RIFF")
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(b)-8))
	copy(b[8:], "WAVEfmt ")
	binary.LittleEndian.PutUint32(b[16:20], 16)
	binary.LittleEndian.PutUint16(b[20:22], 1)
	binary.LittleEndian.PutUint16(b[22:24], 1)
	binary.LittleEndian.PutUint16(b[34:36], 16)
	copy(b[36:], "data")
	binary.LittleEndian.PutUint32(b[40:44], 16)
	return b
}

func TestControlSilentAudioNeedsPCMAndPlaybackLoopTrue(t *testing.T) {
	source := `.class public Lapp/Audio;
.super Ljava/lang/Object;
.method public play()V
const-string v2, "silence.ogg"
invoke-virtual {v0,v2}, Landroid/media/MediaPlayer;->setDataSource(Ljava/lang/String;)V
const/4 v1, 1
invoke-virtual {v0,v1}, Landroid/media/MediaPlayer;->setLooping(Z)V
invoke-virtual {v0}, Landroid/media/MediaPlayer;->start()V
return-void
.end method`
	for _, tc := range []struct {
		name, src       string
		nonSilent, want bool
	}{{"silent_loop", source, false, true}, {"loop_false", strings.ReplaceAll(source, "const/4 v1, 1", "const/4 v1, 0"), false, false}, {"audible", source, true, false}, {"asset_only", strings.ReplaceAll(source, "->setLooping(", "->unrelated("), false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult(t.TempDir())
			if e := os.Mkdir(filepath.Join(r.TargetDir, "assets"), 0700); e != nil {
				t.Fatal(e)
			}
			pcm := controlTestPCM()
			if tc.nonSilent {
				pcm[50] = 1
			}
			if e := os.WriteFile(filepath.Join(r.TargetDir, "assets/silence.ogg"), pcm, 0600); e != nil {
				t.Fatal(e)
			}
			controlTestFile(t, r, "Audio.smali", tc.src)
			item, ok := controlTestRules(r)["android.persistence.silent_audio_keepalive"]
			if ok != tc.want {
				t.Fatalf("finding=%v want=%v: %+v", ok, tc.want, item)
			}
			if ok && item.Kind != finding.KindInventory {
				t.Fatal("capability alone became malware")
			}
		})
	}
}

func TestControlSilentAudioRequiresOrderedStateOnTheStartedPlayer(t *testing.T) {
	const data = "invoke-virtual {v0,v3}, Landroid/media/MediaPlayer;->setDataSource(Ljava/lang/String;)V"
	const loop = "invoke-virtual {v0,v1}, Landroid/media/MediaPlayer;->setLooping(Z)V"
	const start = "invoke-virtual {v0}, Landroid/media/MediaPlayer;->start()V"
	source := `.class public Lapp/Audio;
.super Ljava/lang/Object;
.method public play()V
const-string v3, "silence.ogg"
` + data + `
const/4 v1, 1
` + loop + `
` + start + `
return-void
.end method`
	falseSecond := `invoke-virtual {v2,v3}, Landroid/media/MediaPlayer;->setDataSource(Ljava/lang/String;)V
const/4 v1, 0
invoke-virtual {v2,v1}, Landroid/media/MediaPlayer;->setLooping(Z)V
`
	for _, tc := range []struct {
		name, source string
		want         bool
	}{
		{"pause_is_not_start", strings.ReplaceAll(source, start, strings.ReplaceAll(start, "->start()", "->pause()")), false},
		{"start_without_data_source", strings.ReplaceAll(source, data, ""), false},
		{"start_other_player", strings.ReplaceAll(source, start, strings.ReplaceAll(start, "{v0}", "{v2}")), false},
		{"false_overrides_true_on_same_player", strings.ReplaceAll(source, start, "const/4 v1, 0\n"+loop+"\n"+start), false},
		{"false_second_player_is_not_first_true", strings.ReplaceAll(source, start, falseSecond+strings.ReplaceAll(start, "{v0}", "{v2}")), false},
		{"false_other_player_preserves_first_true", strings.ReplaceAll(source, start, falseSecond+start), true},
		{"loop_after_start", strings.ReplaceAll(strings.ReplaceAll(source, loop, ""), start, start+"\n"+loop), false},
		{"data_source_after_start", strings.ReplaceAll(strings.ReplaceAll(source, data, ""), start, start+"\n"+data), false},
		{"overwritten_receiver", strings.ReplaceAll(source, start, "new-instance v0, Landroid/media/MediaPlayer;\n"+start), false},
		{"false_on_receiver_alias", strings.ReplaceAll(source, start, "move-object v2, v0\nconst/4 v1, 0\ninvoke-virtual {v2,v1}, Landroid/media/MediaPlayer;->setLooping(Z)V\n"+start), false},
		{"unknown_mutation_through_alias", strings.ReplaceAll(source, start, "move-object v2, v0\ninvoke-static {v2}, Lapp/Helper;->mutate(Landroid/media/MediaPlayer;)V\n"+start), false},
		{"branch_invalidates_player_state", strings.ReplaceAll(source, start, ":next\n"+start), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult(t.TempDir())
			if e := os.Mkdir(filepath.Join(r.TargetDir, "assets"), 0700); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(r.TargetDir, "assets/silence.ogg"), controlTestPCM(), 0600); e != nil {
				t.Fatal(e)
			}
			controlTestFile(t, r, "Audio.smali", tc.source)
			_, found := controlTestRules(r)["android.persistence.silent_audio_keepalive"]
			if found != tc.want {
				t.Fatalf("silent persistence=%v want=%v", found, tc.want)
			}
		})
	}
}

func TestControlGuardianLinksNativeImportWithJavaInitializationAndRestart(t *testing.T) {
	source := `.class public Lapp/Guardian;
.super Ljava/lang/Object;
.method private native nativeInit0(Landroid/content/Context;)V
.end method
.method static constructor <clinit>()V
const-string v0, "keepalive_engine"
invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
return-void
.end method
.method public initialize()V
invoke-direct {v0,v1}, Lapp/Guardian;->nativeInit0(Landroid/content/Context;)V
return-void
.end method
.method public static onProcessDied()V
invoke-virtual {v0,v1}, Lapp/Service;->start(Landroid/content/Context;)V
return-void
.end method`
	r := types.NewAnalysisResult("")
	f := controlTestFile(t, r, "Guardian.smali", source)
	r.ArtifactFindings = []types.ArtifactFinding{{Path: "lib/arm64-v8a/libkeepalive_engine.so", Reason: "guardian imports shadowhook_init", Stages: []string{"native-id: guardian-shadowhook-link", "native-category: capability", "native-assessment: capability"}}}
	item := controlTestRules(r)["android.persistence.native_guardian_shadowhook"]
	if item.RuleID == "" || len(item.Evidence) != 4 || item.Kind != finding.KindInventory {
		t.Fatalf("missing linked evidence: %+v", item)
	}
	f.SmaliClass = parseCryptoFixture(t, strings.ReplaceAll(source, "->nativeInit0(", "->unrelated("))
	if _, ok := controlTestRules(r)["android.persistence.native_guardian_shadowhook"]; ok {
		t.Fatal("library name/import alone is not Java initialization")
	}
	artifact := typedFindingFromArtifact(r.ArtifactFindings[0])
	if artifact.RuleID != "native.guardian-shadowhook-link" || artifact.Kind != finding.KindInventory {
		t.Fatalf("native identity/assessment lost: %+v", artifact)
	}
	for _, tc := range []struct {
		name, source string
		want         bool
	}{
		{"actual_other_library_with_unused_guardian_name", strings.ReplaceAll(source, `const-string v0, "keepalive_engine"`, `const-string v2, "keepalive_engine"`+"\n"+`const-string v0, "other"`), false},
		{"unused_other_string_before_actual_guardian", strings.ReplaceAll(source, `const-string v0, "keepalive_engine"`, `const-string v2, "other"`+"\n"+`const-string v0, "keepalive_engine"`), true},
		{"changed_call_argument_register", strings.ReplaceAll(source, "invoke-static {v0}, Ljava/lang/System;->loadLibrary", "const-string v2, \"other\"\ninvoke-static {v2}, Ljava/lang/System;->loadLibrary"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.SmaliClass = parseCryptoFixture(t, tc.source)
			_, ok := controlTestRules(r)["android.persistence.native_guardian_shadowhook"]
			if ok != tc.want {
				t.Fatalf("guardian linkage=%v want=%v", ok, tc.want)
			}
		})
	}
	f.SmaliClass = parseCryptoFixture(t, strings.ReplaceAll(source, "Lapp/Service;->start", "Lapp/Arbitrary;->start"))
	item = controlTestRules(r)["android.persistence.native_guardian_shadowhook"]
	if item.RuleID == "" || strings.Contains(item.Title, "restart") || !strings.Contains(item.Description, "service restart, the hook target and executed hook are not established") {
		t.Fatalf("method named start was overclaimed as a service restart: %+v", item)
	}
}
