package pipeline

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/types"
)

func TestOverlayViewRequiresLocalWindowContext(t *testing.T) {
	for _, withWindow := range []bool{false, true} {
		t.Run(fmt.Sprint(withWindow), func(t *testing.T) {
			d := NewOverlayDetector()
			d.hasSystemAlertWindow = true
			source := `invoke-virtual {v0,v1}, Landroid/view/View;->setVisibility(I)V`
			if withWindow {
				source += "\ninvoke-interface {v0,v1,v2}, Landroid/view/WindowManager;->addView(Landroid/view/View;Landroid/view/ViewGroup$LayoutParams;)V"
			}
			data := []byte(source)
			ctx := &FileDetectContext{Path: "Ui.smali", Content: data, ContentLower: bytes.ToLower(data), FileType: types.FileTypeSmali, IsAppCode: true, LineOffsets: types.NewLineOffsets(data)}
			file := &types.FileAnalysis{Path: ctx.Path}
			d.Detect(ctx, file)
			hit := false
			for _, match := range file.Matches {
				hit = hit || strings.Contains(match.Context, "View manipulation in overlay context")
			}
			if hit != withWindow {
				t.Fatalf("local overlay context=%v, view finding=%v", withWindow, hit)
			}
		})
	}
}

func TestAccessibilityStorageSurvivesRenaming(t *testing.T) {
	e := triageBankingEngine(t)
	source := `.class public Lapp/a;
.super Ljava/lang/Object;
.method public x()V
invoke-virtual {v0}, Landroid/accessibilityservice/AccessibilityService;->getRootInActiveWindow()Landroid/view/accessibility/AccessibilityNodeInfo;
invoke-virtual {v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->getText()Ljava/lang/CharSequence;
invoke-virtual {v2,v3}, Ljava/io/FileOutputStream;->write([B)V
return-void
.end method`
	for _, storage := range []bool{true, false} {
		code := source
		if !storage {
			code = strings.ReplaceAll(code, "Ljava/io/FileOutputStream;->write([B)V", "Ljava/lang/Object;->hashCode()I")
		}
		file := &types.FileAnalysis{Path: "a.smali", SmaliClass: parseCryptoFixture(t, code)}
		hit := false
		for _, r := range evaluateOneFileScoped(e, file, nil) {
			hit = hit || r.RuleID == "accessibility_offline_input_capture"
		}
		if hit != storage {
			t.Fatalf("storage=%v hit=%v", storage, hit)
		}
	}
}

func TestOfflineOverlayNeedsPersistenceAndBlocking(t *testing.T) {
	for _, persist := range []bool{false, true} {
		t.Run(fmt.Sprint(persist), func(t *testing.T) {
			root := t.TempDir()
			manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application><activity android:name="app.Lock" android:launchMode="singleInstance"/></application></manifest>`
			if err := os.WriteFile(filepath.Join(root, "AndroidManifest.xml"), []byte(manifest), 0600); err != nil {
				t.Fatal(err)
			}
			perms := []string{"android.permission.SYSTEM_ALERT_WINDOW"}
			if persist {
				perms = append(perms, "android.permission.FOREGROUND_SERVICE", "android.permission.WAKE_LOCK")
			}
			source := `.class public Lapp/Lock;
.super Landroid/app/Activity;
.method public x()V
invoke-interface {v0,v1,v2}, Landroid/view/WindowManager;->addView(Landroid/view/View;Landroid/view/ViewGroup$LayoutParams;)V
return-void
.end method`
			result := types.NewAnalysisResult(root)
			result.AppPackage = "app"
			file := &types.FileAnalysis{Path: "smali/app/Lock.smali", IsAppCode: true, SmaliClass: parseCryptoFixture(t, source)}
			result.Files[file.Path] = file
			result.Files["AndroidManifest.xml"] = &types.FileAnalysis{Path: "AndroidManifest.xml", XMLData: &types.XMLAnalysis{Permissions: perms, Activities: []string{"app.Lock"}, ManifestSource: manifest}}
			p := &Pipeline{result: result}
			p.enrichAndroidTriage()
			hit := false
			for _, match := range file.Matches {
				hit = hit || match.Pattern == "offline_persistent_overlay" && match.Severity == types.SeverityHigh
			}
			if hit != persist {
				t.Fatalf("persistence=%v locker=%v matches=%+v", persist, hit, file.Matches)
			}
		})
	}
}

func TestAndroidCapabilityResources(t *testing.T) {
	for _, tc := range []struct{ source, want string }{
		{`<device-admin><uses-policies><wipe-data/><force-lock/></uses-policies></device-admin>`, "force-lock, wipe-data"},
		{`<accessibility-service xmlns:android="http://schemas.android.com/apk/res/android" android:canPerformGestures="true" android:canRetrieveWindowContent="false"/>`, "canPerformGestures=true"},
		{`<device-admin><wipe-data/></device-admin>`, ""},
	} {
		file := &types.FileAnalysis{Path: "res/xml/config.xml"}
		detectAndroidResourceCapabilities([]byte(tc.source), file)
		if tc.want == "" {
			if len(file.Matches) != 0 {
				t.Fatal("policy outside uses-policies")
			}
			continue
		}
		if len(file.Matches) != 1 || !strings.Contains(file.Matches[0].Context, tc.want) || file.Matches[0].Severity != types.SeverityInfo {
			t.Fatalf("capabilities=%+v", file.Matches)
		}
	}
}

func TestManifestPriorityIncludesQuietInheritedImplementation(t *testing.T) {
	result := types.NewAnalysisResult(t.TempDir())
	result.AppPackage = "app"
	result.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{Activities: []string{".Main"}, ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:name="app.App"/></manifest>`}}
	result.Files["Main"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "app.Main", SuperClass: "z.Base", Methods: []types.SmaliMethod{{Invokes: []types.Invoke{{Class: "z.Helper", Method: "run"}}}}}}
	result.Files["Base"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "z.Base", Methods: []types.SmaliMethod{{Invokes: []types.Invoke{{Class: "z.Worker", Method: "run"}}}}}}
	ranks := manifestClassPriorities(result)
	for name, want := range map[string]int{"Lapp/Main;": 0, "Lapp/App;": 0, "Lz/Base;": 1, "Lz/Helper;": 1, "Lz/Worker;": 2} {
		if got, ok := ranks[name]; !ok || got != want {
			t.Fatalf("%s rank=%d present=%v want %d", name, got, ok, want)
		}
	}
}

func TestReferencedSDKDoesNotHideReachableAppPackage(t *testing.T) {
	result := types.NewAnalysisResult(t.TempDir())
	result.AppPackage = "app"
	result.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{Activities: []string{"z.a"}}}
	for _, pkg := range []string{"x", "z"} {
		for i := 0; i < 8; i++ {
			name := pkg + "." + string(rune('a'+i))
			path := "smali/" + strings.ReplaceAll(name, ".", "/") + ".smali"
			result.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true, SmaliClass: &types.SmaliClass{Name: name, PackageName: pkg, Methods: []types.SmaliMethod{{Invokes: []types.Invoke{{Class: "androidx.core.SomeClass", Method: "run"}}}}}}
		}
	}
	p := &Pipeline{result: result, filter: filter.NewFilter()}
	p.markReferencedSDKPackages()
	if !result.Files["smali/x/a.smali"].IsLibrary {
		t.Fatal("SDK dependency majority was not recognized")
	}
	if result.Files["smali/z/a.smali"].IsLibrary {
		t.Fatal("manifest app class incorrectly hidden as SDK")
	}
}

func TestOfflineActivityReentryStaticChain(t *testing.T) {
	const impl = `.class public Lapp/a;
.super Ljava/lang/Object;
.implements Lapp/i;
.method public constructor <init>()V
const-class v1, Lapp/Lock;
invoke-virtual {v0,v2,v1}, Landroid/content/Intent;->setClass(Landroid/content/Context;Ljava/lang/Class;)Landroid/content/Intent;
return-void
.end method
.method public x()V
invoke-static {v0}, Landroid/provider/Settings;->canDrawOverlays(Landroid/content/Context;)Z
invoke-virtual {v0}, Landroid/app/KeyguardManager;->isKeyguardLocked()Z
invoke-virtual {v0}, Landroid/os/PowerManager;->isInteractive()Z
invoke-virtual {v0,v1}, Landroid/content/Context;->startActivity(Landroid/content/Intent;)V
return-void
.end method`
	const receiver = `.class public Lapp/r;
.super Landroid/content/BroadcastReceiver;
.method public onReceive(Landroid/content/Context;Landroid/content/Intent;)V
const-string v1, "android.intent.action.CLOSE_SYSTEM_DIALOGS"
invoke-interface {v0}, Lapp/i;->x()V
return-void
.end method`
	for _, tc := range []struct {
		name, code, callback string
		want                 bool
	}{
		{"behavioral_chain", impl, receiver, true},
		{"unrelated_target_register", strings.ReplaceAll(impl, "{v0,v2,v1}", "{v0,v2,v3}"), receiver, false},
		{"no_callback", impl, strings.ReplaceAll(receiver, "Lapp/i;->x()V", "Lapp/i;->y()V"), false},
		{"ordinary_launch", strings.ReplaceAll(impl, "canDrawOverlays", "canWrite"), receiver, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/><uses-permission android:name="android.permission.FOREGROUND_SERVICE"/><uses-permission android:name="android.permission.WAKE_LOCK"/><application><activity android:name="app.Lock" android:launchMode="singleInstance"/></application></manifest>`
			if err := os.WriteFile(filepath.Join(root, "AndroidManifest.xml"), []byte(manifest), 0600); err != nil {
				t.Fatal(err)
			}
			result := types.NewAnalysisResult(root)
			result.AppPackage = "app"
			result.Files["AndroidManifest.xml"] = &types.FileAnalysis{Path: "AndroidManifest.xml", XMLData: &types.XMLAnalysis{ManifestSource: manifest}}
			a := &types.FileAnalysis{Path: "smali/app/a.smali", IsAppCode: true, SmaliClass: parseCryptoFixture(t, tc.code)}
			b := &types.FileAnalysis{Path: "smali/app/r.smali", IsAppCode: true, SmaliClass: parseCryptoFixture(t, tc.callback)}
			p := &Pipeline{result: result, androidCodeIndex: map[string]*types.FileAnalysis{a.Path: a, b.Path: b}}
			p.detectOfflineActivityReentry()
			if (len(a.Matches) > 0) != tc.want {
				t.Fatalf("want=%v matches=%+v", tc.want, a.Matches)
			}
			if tc.want && len(a.Matches[0].Evidence) < 4 {
				t.Fatal("missing static witnesses")
			}
		})
	}
}

func TestAndroidTriageDecodedCorpus(t *testing.T) {
	root := os.Getenv("MEGA_ANALYZER_ANDROID_TRIAGE_FIXTURE")
	if root == "" {
		t.Skip("optional local APK fixture")
	}
	result := types.NewAnalysisResult(root)
	manifestSource, err := os.ReadFile(filepath.Join(root, "AndroidManifest.xml"))
	if err != nil {
		t.Fatal(err)
	}
	result.Files["AndroidManifest.xml"] = &types.FileAnalysis{Path: "AndroidManifest.xml", XMLData: &types.XMLAnalysis{ManifestSource: string(manifestSource)}}
	manifest, err := bridgeDecodeManifest(manifestSource)
	if err != nil {
		t.Fatal(err)
	}
	result.AppPackage = manifest.Package
	p := &Pipeline{result: result, filter: filter.NewFilter(), androidCodeIndex: make(map[string]*types.FileAnalysis)}
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".smali") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		class := parseCryptoFixture(t, string(data))
		file := &types.FileAnalysis{Path: rel, IsAppCode: true, SmaliClass: class}
		p.androidCodeIndex[rel] = file
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	p.prepareAndroidTriage()
	p.detectOfflineActivityReentry()
	found := false
	for _, file := range p.result.Files {
		for _, match := range file.Matches {
			found = found || match.Pattern == "offline_activity_reentry"
		}
	}
	if !found {
		t.Fatal("APK static reentry chain was not recognized")
	}
}
