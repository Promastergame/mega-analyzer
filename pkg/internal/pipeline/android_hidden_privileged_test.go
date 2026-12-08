package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const privilegedHiddenShell = `.class public Lapp/Shell;
.super Ljava/lang/Object;
.method public run()V
 const-string v0, "android.app.ActivityManager"
 const-string v1, "android.os.ShellCallback"
 const-string v2, "shellCommand"
 invoke-virtual {v0,v2,v1}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
 move-result-object v3
 invoke-virtual {v3,v4,v5}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
 return-void
.end method`

const privilegedHiddenInstall = `.class public Lapp/Installer;
.super Ljava/lang/Object;
.method public run()V
 invoke-virtual {v0}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;
 move-result-object v0
 const-string v1, "android.content.pm.IPackageInstallObserver2"
 const-string v2, "installPackage"
 invoke-virtual {v0,v2,v1}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
 move-result-object v3
 invoke-virtual {v3,v0,v5}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
 return-void
.end method`

func TestHiddenPrivilegedReflectionRequiresSelectedInvokedMethod(t *testing.T) {
	for _, fixture := range []struct{ rule, source string }{
		{"android.execution.hidden_binder_shell", privilegedHiddenShell},
		{"android.installation.hidden_package_manager", privilegedHiddenInstall},
	} {
		for _, variant := range []string{"positive", "lookup_only", "wrong_name_argument", "overwritten_result", "sdk_only", "wrong_receiver"} {
			t.Run(fixture.rule+"/"+variant, func(t *testing.T) {
				source := fixture.source
				switch variant {
				case "lookup_only":
					source = strings.Replace(source, "invoke-virtual {v3,", "# removed invoke {v3,", 1)
				case "wrong_name_argument":
					source = strings.Replace(source, "{v0,v2,v1}", "{v0,v9,v1}", 1)
				case "overwritten_result":
					source = strings.Replace(source, "move-result-object v3", "move-result-object v3\n const/4 v3, 0", 1)
				case "wrong_receiver":
					source = strings.Replace(source, "invoke-virtual {v3,", "invoke-virtual {v8,", 1)
				}
				r := bankingRegressionResult(privilegedOperationsManifest)
				file := bankingDispatchFixture(t, r, "Operation.smali", source)
				file.IsLibrary = variant == "sdk_only"
				item, exists := privilegedOperationsByRule(r)[fixture.rule]
				if exists != (variant == "positive") {
					t.Fatalf("capability=%v: %+v", exists, item)
				}
				if exists && (item.Severity != "high" || len(item.Evidence) < 3) {
					t.Fatalf("missing selected/invoked operation evidence: %+v", item)
				}
			})
		}
	}
}

func privilegedControllerFixture(t *testing.T) *types.AnalysisResult {
	r := bankingRegressionResult(privilegedOperationsManifest)
	for path, source := range map[string]string{
		"Wrapper.smali": `.class public Lapp/Mirror;
.super Ljava/lang/Object;
.method public select(Ljava/lang/String;[Ljava/lang/Class;)Lapp/Mirror;
 invoke-virtual {v0,p1,p2}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
 return-object p0
.end method
.method public execute([Ljava/lang/Object;)Ljava/lang/Object;
 invoke-virtual {v0,v1,p1}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
 return-object v0
.end method`,
		"Intercept.smali": `.class public Lapp/Intercept;
.super Ljava/lang/Object;
.field private selected:Lapp/Mirror;
.field private other:Lapp/Mirror;
.method public prepare()V
 const-string v0, "android.app.ActivityManagerNative"
 const-class v1, Landroid/app/IActivityController;
 const-string v2, "setActivityController"
 invoke-virtual {v0,v2,v1}, Lapp/Mirror;->select(Ljava/lang/String;[Ljava/lang/Class;)Lapp/Mirror;
 move-result-object v3
 iput-object v3,p0,Lapp/Intercept;->selected:Lapp/Mirror;
 return-void
.end method
.method public register()V
 new-instance v4, Lapp/Intercept$Watcher;
 invoke-direct {v4}, Lapp/Intercept$Watcher;-><init>()V
 iget-object v3,p0,Lapp/Intercept;->selected:Lapp/Mirror;
 filled-new-array {v4}, [Ljava/lang/Object;
 move-result-object v5
 invoke-virtual {v3,v5}, Lapp/Mirror;->execute([Ljava/lang/Object;)Ljava/lang/Object;
 return-void
.end method`,
		"Watcher.smali": `.class public Lapp/Intercept$Watcher;
.super Landroid/app/IActivityController$Stub;
.method public constructor <init>()V
 invoke-direct {p0}, Landroid/app/IActivityController$Stub;-><init>()V
 return-void
.end method
.method public activityStarting(Landroid/content/Intent;Ljava/lang/String;)Z
 invoke-virtual {v0,p1}, Landroid/content/Context;->startActivity(Landroid/content/Intent;)V
 const/4 v0, 0x1
 return v0
.end method`,
	} {
		bankingDispatchFixture(t, r, path, source)
	}
	return r
}

func TestActivityControllerTracksSemanticWrapperAndExactField(t *testing.T) {
	for _, variant := range []string{"positive", "positive_new_array", "wrong_field", "unregistration_only", "constructed_unused_null", "unrelated_array_argument", "array_overwritten", "unknown_wrapper", "unrelated_controller"} {
		t.Run(variant, func(t *testing.T) {
			r := privilegedControllerFixture(t)
			file := r.Files["Intercept.smali"]
			source := ".class public Lapp/Intercept;\n.super Ljava/lang/Object;\n" + strings.Join(file.SmaliClass.Methods[0].Body, "\n") + "\n" + strings.Join(file.SmaliClass.Methods[1].Body, "\n")
			switch variant {
			case "positive_new_array":
				source = strings.Replace(source, "filled-new-array {v4}, [Ljava/lang/Object;\n move-result-object v5", "const/4 v6, 0x1\n new-array v5,v6,[Ljava/lang/Object;\n const/4 v6, 0x0\n aput-object v4,v5,v6", 1)
			case "wrong_field":
				source = strings.Replace(source, "iget-object v3,p0,Lapp/Intercept;->selected", "iget-object v3,p0,Lapp/Intercept;->other", 1)
			case "unregistration_only":
				source = strings.Replace(source, "invoke-direct {v4}, Lapp/Intercept$Watcher;-><init>()V", "const/4 v4, 0", 1)
			case "constructed_unused_null":
				source = strings.Replace(source, "filled-new-array {v4}", "const/4 v6, 0\n filled-new-array {v6}", 1)
			case "unrelated_array_argument":
				source = strings.Replace(source, "{v3,v5}, Lapp/Mirror;->execute", "{v3,v8}, Lapp/Mirror;->execute", 1)
			case "array_overwritten":
				source = strings.Replace(source, "move-result-object v5", "move-result-object v5\n const/4 v5, 0", 1)
			case "unknown_wrapper":
				delete(r.Files, "Wrapper.smali")
			case "unrelated_controller":
				r.Files["Watcher.smali"].SmaliClass.Name = "app.Other$Watcher"
			}
			bankingDispatchFixture(t, r, "Intercept.smali", source)
			item, ok := privilegedOperationsByRule(r)["android.interception.activity_controller"]
			if ok != (variant == "positive" || variant == "positive_new_array") {
				t.Fatalf("interception=%v: %+v", ok, item)
			}
			if ok && (item.Severity != "high" || len(item.Evidence) < 5 || !strings.Contains(item.Description, "replacement UI launches")) {
				t.Fatalf("missing callback, permission or launch path: %+v", item)
			}
		})
	}
}

func TestDumpsysForegroundObservationRequiresExecArgumentAndParsing(t *testing.T) {
	const source = `.class public Lapp/Observe;
.super Ljava/lang/Object;
.method public observe()V
 const-string v1, "dumpsys activity activities"
 invoke-virtual {v0,v1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
 const-string v2, "mResumedActivity:"
 invoke-virtual {v3,v2}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
 return-void
.end method`
	for _, variant := range []string{"positive", "wrong_exec_argument", "unparsed_marker", "diagnostic_only"} {
		r := bankingRegressionResult(privilegedOperationsManifest)
		body := source
		switch variant {
		case "wrong_exec_argument":
			body = strings.Replace(body, "{v0,v1}", "{v0,v8}", 1)
		case "unparsed_marker":
			body = strings.Replace(body, "{v3,v2}", "{v3,v8}", 1)
		case "diagnostic_only":
			body = strings.Replace(body, "dumpsys activity activities", "dumpsys meminfo", 1)
		}
		bankingDispatchFixture(t, r, "Observe.smali", body)
		item, ok := privilegedOperationsByRule(r)["android.observation.dumpsys_foreground_activity"]
		if ok != (variant == "positive") {
			t.Fatalf("%s: observation=%v: %+v", variant, ok, item)
		}
		if ok && (item.Kind != finding.KindInventory || strings.Contains(item.Title, "Banking")) {
			t.Fatalf("generic observation became malware attribution: %+v", item)
		}
	}
}

func TestHiddenPrivilegedDirectCalls(t *testing.T) {
	r := privilegedControllerFixture(t)
	bankingDispatchFixture(t, r, "Intercept.smali", `.class public Lapp/Intercept;
.super Ljava/lang/Object;
.method public register()V
 new-instance v4, Lapp/Intercept$Watcher;
 invoke-direct {v4}, Lapp/Intercept$Watcher;-><init>()V
 invoke-interface {v0,v4,v1}, Landroid/app/IActivityManager;->setActivityController(Landroid/app/IActivityController;Z)V
 invoke-interface {v0,v1,v2,v3,v4,v5,v6}, Landroid/os/IBinder;->shellCommand(Ljava/io/FileDescriptor;Ljava/io/FileDescriptor;Ljava/io/FileDescriptor;[Ljava/lang/String;Landroid/os/ShellCallback;Landroid/os/ResultReceiver;)V
 invoke-virtual {v0,v1,v2,v3,v4}, Landroid/content/pm/PackageManager;->installPackage(Landroid/net/Uri;Landroid/content/pm/IPackageInstallObserver;ILjava/lang/String;)V
 return-void
.end method`)
	items := privilegedOperationsByRule(r)
	for _, rule := range []string{"android.interception.activity_controller", "android.execution.hidden_binder_shell", "android.installation.hidden_package_manager"} {
		if items[rule].Severity != "high" {
			t.Errorf("direct hidden API missing %s: %+v", rule, items[rule])
		}
	}
}

func TestDirectActivityControllerRequiresActualInstanceArgument(t *testing.T) {
	for _, argument := range []string{"v4", "v5", "v6"} {
		r := privilegedControllerFixture(t)
		bankingDispatchFixture(t, r, "Intercept.smali", `.class public Lapp/Intercept;
.super Ljava/lang/Object;
.method public register()V
 new-instance v4, Lapp/Intercept$Watcher;
 invoke-direct {v4}, Lapp/Intercept$Watcher;-><init>()V
 const/4 v5, 0
 new-instance v6, Ljava/lang/Object;
 invoke-direct {v6}, Ljava/lang/Object;-><init>()V
 invoke-interface {v0,`+argument+`,v1}, Landroid/app/IActivityManager;->setActivityController(Landroid/app/IActivityController;Z)V
 return-void
.end method`)
		_, found := privilegedOperationsByRule(r)["android.interception.activity_controller"]
		if found != (argument == "v4") {
			t.Fatalf("controller argument %s: interception=%v", argument, found)
		}
	}
}
