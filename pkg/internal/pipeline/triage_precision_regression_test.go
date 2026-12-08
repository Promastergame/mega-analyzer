package pipeline

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/configs"
	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

func triageBankingEngine(t *testing.T) *rules.Engine {
	t.Helper()
	data, ok := configs.File("banking_threats.json")
	if !ok {
		t.Fatal("missing banking rules")
	}
	e := rules.NewEngine()
	if err := e.LoadRulesFromBytes("banking", data); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestFakeCallsRequiresCoLocatedCallInvocation(t *testing.T) {
	e := triageBankingEngine(t)
	perms := []string{"android.permission.SYSTEM_ALERT_WINDOW", "android.permission.CALL_PHONE", "android.permission.PROCESS_OUTGOING_CALLS", "android.permission.INTERNET"}
	for _, tc := range []struct {
		name, call string
		want       bool
	}{
		{"looping_keep_alive", "", false},
		{"call_control", "invoke-virtual {v0}, Landroid/telecom/TelecomManager;->endCall()Z", true},
		{"dialer_inventory", "invoke-virtual {v0}, Landroid/telecom/TelecomManager;->getDefaultDialerPackage()Ljava/lang/String;", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := fmt.Sprintf(`.class public Lapp/KeepAlive;
.super Landroid/app/Service;
.method public onCreate()V
const/4 v1, 1
invoke-virtual {v0, v1}, Landroid/media/MediaPlayer;->setLooping(Z)V
%s
return-void
.end method`, tc.call)
			fa := &types.FileAnalysis{Path: "KeepAlive.smali", SmaliClass: parseCryptoFixture(t, source)}
			got := false
			for _, r := range evaluateOneFileScoped(e, fa, perms) {
				if r.RuleID == "bank_combo_fakecalls_vishing" {
					got = true
				}
			}
			if got != tc.want {
				t.Fatalf("fake calls=%v, want %v", got, tc.want)
			}
			// A call invocation elsewhere in the APK cannot complete this file's rule.
			if !tc.want {
				for _, r := range e.EvaluateGlobalRules(&rules.ConditionContext{Permissions: perms, APICalls: []string{"MediaPlayer", "TelecomManager.endCall"}}) {
					if r.RuleID == "bank_combo_fakecalls_vishing" {
						t.Fatal("call rule escaped file scope")
					}
				}
			}
		})
	}
}

func TestAccessibilityCaptureAndLockControlAreActionableAndFileScoped(t *testing.T) {
	e := triageBankingEngine(t)
	source := `.class public Lapp/Client;
.super Ljava/lang/Object;
.method public static OfflineKeyLogger()V
invoke-virtual {v0}, Landroid/accessibilityservice/AccessibilityService;->getRootInActiveWindow()Landroid/view/accessibility/AccessibilityNodeInfo;
invoke-virtual {v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->getText()Ljava/lang/CharSequence;
invoke-virtual {v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->isPassword()Z
invoke-virtual {v6, v7}, Ljava/io/FileOutputStream;->write([B)V
invoke-virtual {v2}, Landroid/app/KeyguardManager;->isKeyguardLocked()Z
invoke-virtual {v0, v3, v4, v5}, Landroid/accessibilityservice/AccessibilityService;->dispatchGesture(Landroid/accessibilityservice/GestureDescription;Landroid/accessibilityservice/AccessibilityService$GestureResultCallback;Landroid/os/Handler;)Z
return-void
.end method`
	fa := &types.FileAnalysis{Path: "Client.smali", IsAppCode: true, SmaliClass: parseCryptoFixture(t, source)}
	hits := map[string]bool{}
	for _, r := range evaluateOneFileScoped(e, fa, nil) {
		hits[r.RuleID] = true
	}
	for _, id := range []string{"accessibility_offline_input_capture", "accessibility_lock_screen_gesture_control"} {
		if !hits[id] {
			t.Fatalf("missing %s", id)
		}
	}
	// Routine accessible text rendering, without keylogging and lock handling,
	// must remain below these new actionable rules.
	ordinary := strings.ReplaceAll(source, "OfflineKeyLogger", "RenderText")
	ordinary = strings.ReplaceAll(ordinary, "Ljava/io/FileOutputStream;->write([B)V", "Ljava/lang/Object;->hashCode()I")
	ordinary = strings.ReplaceAll(ordinary, "Landroid/app/KeyguardManager;->isKeyguardLocked()Z", "Ljava/lang/Object;->hashCode()I")
	fa.SmaliClass = parseCryptoFixture(t, ordinary)
	for _, r := range evaluateOneFileScoped(e, fa, nil) {
		if r.RuleID == "accessibility_offline_input_capture" || r.RuleID == "accessibility_lock_screen_gesture_control" {
			t.Fatalf("routine accessibility matched %s", r.RuleID)
		}
	}
}

func TestConfiguredEndpointPortTracksFieldOwnership(t *testing.T) {
	const source = `.class public Lapp/SocketInfo;
.super Ljava/lang/Object;
.method static constructor <clinit>()V
const-string v0, "77.105.161.187"
sput-object v0, Lapp/SocketInfo;->HOST:Ljava/lang/String;
const-string v0, "4114"
sput-object v0, Lapp/SocketInfo;->PORT:Ljava/lang/String;
return-void
.end method`
	cls := parseCryptoFixture(t, source)
	if got := configuredPortForIP(cls, "77.105.161.187"); got != "4114" {
		t.Fatalf("port=%q", got)
	}
	if got := configuredPortForIP(cls, "192.0.2.1"); got != "" {
		t.Fatalf("unrelated host paired to %q", got)
	}
	for _, bad := range []string{
		strings.ReplaceAll(source, "->PORT:", "->VERSION:"),
		strings.ReplaceAll(source, "sput-object v0, Lapp/SocketInfo;->PORT", "sput-object v1, Lapp/SocketInfo;->PORT"),
		strings.ReplaceAll(source, "4114", "99999"),
		strings.ReplaceAll(source, "Lapp/SocketInfo;->PORT", "Lapp/Other;->PORT"),
	} {
		if got := configuredPortForIP(parseCryptoFixture(t, bad), "77.105.161.187"); got != "" {
			t.Fatalf("unrelated/invalid field became port %q", got)
		}
	}
}

func TestPhantomComponentsRetainWeightWithoutEncryptedAsset(t *testing.T) {
	r := &types.AnalysisResult{CodeRecovery: &types.CodeRecoverySummary{UnresolvedComponents: []types.UnresolvedManifestComponent{{Class: "core.libs.camera", Kind: "service", Line: 20}}}, Coverage: types.CoverageStats{AnalyzedClasses: 12}}
	items := phantomComponentFindings(r)
	if len(items) != 1 || items[0].Severity != "medium" || items[0].Locations[0].Line != 20 {
		t.Fatalf("missing concrete medium finding: %+v", items)
	}
	r.Coverage.ParseFailed = 1
	if items := phantomComponentFindings(r); len(items) != 0 {
		t.Fatal("incomplete coverage promoted absent class")
	}
	r.Coverage.ParseFailed = 0
	r.CodeRecovery.UnresolvedComponents[0].Class = "androidx.core.Library"
	if items := phantomComponentFindings(r); len(items) != 0 {
		t.Fatal("library-only mismatch promoted")
	}
}

func TestSampleManifestInventoryResolvesApplicationLabel(t *testing.T) {
	// Optional sample integration; the core rule/ownership tests above use only
	// synthetic inputs. Never install or execute the APK.
	z, err := zip.OpenReader(filepath.Join("..", "..", "..", "most_danger.apk"))
	if os.IsNotExist(err) {
		t.Skip("local APK sample not available")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	root := t.TempDir()
	for _, f := range z.File {
		if f.Name == "resources.arsc" {
			in, e := f.Open()
			if e != nil {
				t.Fatal(e)
			}
			data, e := io.ReadAll(io.LimitReader(in, 16<<20))
			in.Close()
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(root, f.Name), data, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	content := []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture"><application android:label="@string/app_name"/></manifest>`)
	ctx := createDetectorCtx("AndroidManifest.xml", content, types.FileTypeXML)
	ctx.Job.Path = filepath.Join(root, "AndroidManifest.xml")
	fa := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(content)))
	NewManifestInfoDetector().Detect(ctx, fa)
	for _, m := range fa.Matches {
		if m.Context == "Application label" {
			if m.Pattern != "DoxGram.dox" {
				t.Fatalf("label=%q, text=%q", m.Pattern, m.Text)
			}
			return
		}
	}
	t.Fatal("application label inventory missing")
}
