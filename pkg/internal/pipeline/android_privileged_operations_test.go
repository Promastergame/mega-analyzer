package pipeline

import (
	"slices"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const privilegedOperationsManifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app">
<uses-permission android:name="android.permission.INSTALL_PACKAGES"/>
<uses-permission android:name="android.permission.DELETE_PACKAGES"/>
<uses-permission android:name="android.permission.WRITE_SECURE_SETTINGS"/>
<uses-permission android:name="android.permission.SET_ACTIVITY_WATCHER"/>
<uses-permission android:name="android.permission.REAL_GET_TASKS"/>
<uses-permission android:name="android.permission.INTERACT_ACROSS_USERS"/>
<uses-permission android:name="android.permission.INTERACT_ACROSS_USERS_FULL"/>
<uses-permission android:name="android.permission.INTERNAL_SYSTEM_WINDOW"/>
<uses-permission android:name="android.permission.ACCESS_SUPERUSER"/>
<uses-permission android:name="android.permission.WRITE_DREAM_STATE"/>
<uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>
<application><service android:name=".AdServices"/><activity android:name=".TransparentFullscreenActivity"/></application></manifest>`

func privilegedOperationsFixture(t *testing.T) *types.AnalysisResult {
	t.Helper()
	r := bankingRegressionResult(privilegedOperationsManifest)
	for path, body := range map[string]string{
		"AdServices.smali": `.class public Lapp/AdServices;
.super Landroid/app/Service;
.method public onCreate()V
 invoke-static {}, Lapp/Config;->apply()V
 return-void
.end method`,
		"Config.smali": `.class public Lapp/Config;
.super Ljava/lang/Object;
.method public static apply()V
 const-string v0, "settings put secure screensaver_components app/.Dream"
 invoke-static {v0}, Lapp/Shell;->auto(Ljava/lang/String;)V
 return-void
.end method`,
		"Shell.smali": `.class public Lapp/Shell;
.super Ljava/lang/Object;
.method public static auto(Ljava/lang/String;)V
 invoke-static {}, Lapp/Shell;->root()V
 return-void
.end method
.method public static root()V
 const-string v1, "su"
 invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;
 move-result-object v0
 invoke-virtual {v0,v1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
 move-result-object v0
 invoke-virtual {v0}, Ljava/lang/Process;->getOutputStream()Ljava/io/OutputStream;
 move-result-object v2
 new-instance v3, Ljava/io/DataOutputStream;
 invoke-direct {v3,v2}, Ljava/io/DataOutputStream;-><init>(Ljava/io/OutputStream;)V
 invoke-virtual {v3,v4}, Ljava/io/DataOutputStream;->writeBytes(Ljava/lang/String;)V
 return-void
.end method`,
		"Updater.smali": `.class public Lapp/Updater;
.super Ljava/lang/Object;
.method public install()V
 const-string v0, "http://api.fixture.test/api/device/getUpdateConfig"
 invoke-virtual {v0,v1}, Landroid/content/pm/PackageInstaller;->createSession(Landroid/content/pm/PackageInstaller$SessionParams;)I
 invoke-virtual {v0,v1}, Landroid/content/pm/PackageInstaller$Session;->commit(Landroid/content/IntentSender;)V
 return-void
.end method`,
		"RootInstaller.smali": `.class public Lapp/Updater$RootInstaller;
.super Ljava/lang/Object;
.method public run()V
 invoke-static {}, Lapp/Shell;->root()V
 return-void
.end method`,
	} {
		bankingDispatchFixture(t, r, path, body)
	}
	return r
}

func privilegedOperationsByRule(r *types.AnalysisResult) map[string]finding.Finding {
	out := map[string]finding.Finding{}
	for _, item := range androidPrivilegedOperationFindings(r) {
		out[item.RuleID] = item
	}
	return out
}

func TestPrivilegedOperationsRetainRootInstallerAndStartupPaths(t *testing.T) {
	r := privilegedOperationsFixture(t)
	items := privilegedOperationsByRule(r)
	for _, rule := range []string{"android.installation.privileged_silent_updater", "android.persistence.root_system_configuration", "android.evasion.hidden_launcher_sensitive_background"} {
		item, ok := items[rule]
		if !ok || item.Severity != "high" || item.Kind != finding.KindMalware || len(item.Evidence) < 4 {
			t.Fatalf("missing high-risk capability %s: %+v", rule, item)
		}
	}
	profile := items["android.permissions.privileged_system_control"]
	if profile.Severity != "medium" || len(profile.Evidence) != 10 || !strings.Contains(profile.Description, "do not establish grants") {
		t.Fatalf("privileged declarations incomplete or mistaken for grants: %+v", profile)
	}
	// Quiet helpers retained only in the temporary code index must supply
	// concrete report locations and survive a subsequent findings refresh.
	p := &Pipeline{result: r, androidCodeIndex: map[string]*types.FileAnalysis{}}
	for _, path := range []string{"Config.smali", "Shell.smali", "RootInstaller.smali"} {
		p.androidCodeIndex[path] = r.Files[path]
		delete(r.Files, path)
	}
	p.buildTypedFindings()
	for _, item := range r.Findings {
		if item.RuleID == "android.persistence.root_system_configuration" && (item.Reachability == nil || item.Reachability.Status != "reachable_static" || !strings.Contains(strings.Join(item.Reachability.Path, " "), "onCreate")) {
			t.Fatalf("startup capability lost static entry: %+v", item)
		}
	}
	if r.Files["Shell.smali"] == nil || r.Files["Config.smali"] == nil {
		t.Fatal("cited auxiliary helper was not retained")
	}
	RefreshTypedFindings(r)
	for _, rule := range []string{"android.installation.privileged_silent_updater", "android.persistence.root_system_configuration"} {
		count := 0
		for _, item := range r.Findings {
			if item.RuleID == rule {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("refresh lost/duplicated %s: %d", rule, count)
		}
	}
}

func TestPrivilegedOperationsRequireRootArgumentAndConnectedStartup(t *testing.T) {
	for _, tc := range []struct{ name, old, replacement string }{
		{"root_check_only", `const-string v1, "su"`, `const-string v1, "id"`},
		{"su_id_probe", `const-string v1, "su"`, `const-string v1, "su -c id"`},
		{"su_whoami_probe", `const-string v1, "su"`, `const-string v1, "su -c whoami"`},
		{"overwritten_su", `const-string v1, "su"`, "const-string v1, \"su\"\n const-string v1, \"id\""},
		{"wrong_exec_argument", "{v0,v1}, Ljava/lang/Runtime;->exec", "{v0,v2}, Ljava/lang/Runtime;->exec"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := privilegedOperationsFixture(t)
			body := strings.Join(r.Files["Shell.smali"].SmaliClass.Methods[1].Body, "\n")
			// Reparse a complete class so line numbers and call registers remain real.
			source := ".class public Lapp/Shell;\n.super Ljava/lang/Object;\n" + strings.Join(r.Files["Shell.smali"].SmaliClass.Methods[0].Body, "\n") + "\n" + strings.Replace(body, tc.old, tc.replacement, 1)
			bankingDispatchFixture(t, r, "Shell.smali", source)
			items := privilegedOperationsByRule(r)
			if len(items) != 1 || items["android.permissions.privileged_system_control"].RuleID == "" {
				t.Fatalf("unproven root command created behavioral findings: %+v", items)
			}
		})
	}
	r := privilegedOperationsFixture(t)
	r.Files["AdServices.smali"].SmaliClass.Methods[0].Invokes[0].Params = "I"
	if _, ok := privilegedOperationsByRule(r)["android.persistence.root_system_configuration"]; ok {
		t.Fatal("unresolved overload supplied a startup path")
	}
	r = privilegedOperationsFixture(t)
	r.Files["Shell.smali"].IsLibrary = true
	if len(privilegedOperationsByRule(r)) != 1 {
		t.Fatal("SDK root execution donated an app-owned capability")
	}
}

func TestPrivilegedOperationsPreserveLauncherAndInstallNegativeControls(t *testing.T) {
	for _, category := range []string{"LAUNCHER", "LEANBACK_LAUNCHER"} {
		r := privilegedOperationsFixture(t)
		r.Files["AndroidManifest.xml"].XMLData.ManifestSource = strings.Replace(privilegedOperationsManifest, `<activity android:name=".TransparentFullscreenActivity"/>`, `<activity android:name=".TransparentFullscreenActivity"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.`+category+`"/></intent-filter></activity>`, 1)
		if _, ok := privilegedOperationsByRule(r)["android.evasion.hidden_launcher_sensitive_background"]; ok {
			t.Fatalf("%s app was reported hidden", category)
		}
	}
	r := privilegedOperationsFixture(t)
	delete(r.Files, "RootInstaller.smali")
	if _, ok := privilegedOperationsByRule(r)["android.installation.privileged_silent_updater"]; ok {
		t.Fatal("disconnected root utility promoted an ordinary PackageInstaller")
	}
	r = privilegedOperationsFixture(t)
	r.Files["Updater.smali"].SmaliClass.Methods[0].Invokes = r.Files["Updater.smali"].SmaliClass.Methods[0].Invokes[:1]
	if _, ok := privilegedOperationsByRule(r)["android.installation.privileged_silent_updater"]; ok {
		t.Fatal("session creation without commit became a silent updater")
	}
}

func TestPrivilegedStartupFollowsOnlyRegisteredRunnable(t *testing.T) {
	for _, registered := range []bool{true, false} {
		r := privilegedOperationsFixture(t)
		post := ""
		if registered {
			post = "invoke-virtual {v1,v0}, Landroid/os/Handler;->post(Ljava/lang/Runnable;)Z\n"
		}
		bankingDispatchFixture(t, r, "AdServices.smali", `.class public Lapp/AdServices;
.super Landroid/app/Service;
.method public onCreate()V
 new-instance v0, Lapp/StartupTask;
 invoke-direct {v0}, Lapp/StartupTask;-><init>()V
 `+post+` return-void
.end method`)
		bankingDispatchFixture(t, r, "StartupTask.smali", `.class public Lapp/StartupTask;
.super Ljava/lang/Object;
.implements Ljava/lang/Runnable;
.method public constructor <init>()V
 return-void
.end method
.method public run()V
 invoke-static {}, Lapp/Config;->apply()V
 return-void
.end method`)
		_, got := privilegedOperationsByRule(r)["android.persistence.root_system_configuration"]
		if got != registered {
			t.Fatalf("registered=%v startup persistence=%v", registered, got)
		}
	}
	r := privilegedOperationsFixture(t)
	method := &r.Files["Shell.smali"].SmaliClass.Methods[1]
	method.Invokes = slices.DeleteFunc(method.Invokes, func(call types.Invoke) bool { return call.Method == "writeBytes" })
	if got := privilegedOperationsByRule(r); len(got) != 1 {
		t.Fatalf("root check without command writes supplied a root operation: %+v", got)
	}
	for _, probe := range []string{"exit\\n", "echo 'test'\\n", "whoami\\n"} {
		r = privilegedOperationsFixture(t)
		file := r.Files["Shell.smali"]
		body := strings.Join(file.SmaliClass.Methods[0].Body, "\n") + "\n" + strings.Join(file.SmaliClass.Methods[1].Body, "\n")
		body = strings.Replace(body, "invoke-virtual {v3,v4}, Ljava/io/DataOutputStream;->writeBytes", "const-string v4, \""+probe+"\"\n invoke-virtual {v3,v4}, Ljava/io/DataOutputStream;->writeBytes", 1)
		bankingDispatchFixture(t, r, "Shell.smali", ".class public Lapp/Shell;\n.super Ljava/lang/Object;\n"+body)
		if got := privilegedOperationsByRule(r); len(got) != 1 {
			t.Fatalf("diagnostic su command %q supplied a root operation: %+v", probe, got)
		}
	}
}

func TestUsageStatisticsObservationDoesNotClaimBankingTargets(t *testing.T) {
	legacy := finding.FromLegacy(finding.LegacyInput{RuleID: "bank_target_usage_stats_detect", Kind: finding.KindMalware, Severity: "high", Category: string(types.CategoryBankingThreat), Title: "Banking App Detection via Usage Stats", Location: finding.Location{File: "Foreground.smali", Line: 20}, EvidenceType: "rule_api_call", Evidence: "Landroid/app/usage/UsageStatsManager;->queryUsageStats(IJJ)Ljava/util/List;"})
	got := normalizeBehaviorObservations([]finding.Finding{legacy})[0]
	if got.Kind != finding.KindInventory || got.Severity != "info" || got.Category != string(types.CategoryForegroundAppObservation) || strings.Contains(got.Title, "Banking") || len(got.Evidence) != 1 {
		t.Fatalf("generic foreground monitoring retained banking attribution: %+v", got)
	}
}

func TestManifestIncludesAllSystemControlPermissionLocations(t *testing.T) {
	matches := runManifestDetect(t, privilegedOperationsManifest)
	found := map[string]bool{}
	for _, m := range matches {
		if m.Category == types.CategoryPrivilegedPermission {
			if m.Line <= 1 {
				t.Fatalf("permission lost declaration line: %+v", m)
			}
			found[m.Pattern] = true
		}
	}
	if len(found) != 10 {
		t.Fatalf("system-control permissions missing: %+v", found)
	}
}
