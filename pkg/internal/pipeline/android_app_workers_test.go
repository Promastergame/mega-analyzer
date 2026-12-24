package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
)

func TestAppWorkerSchedulingRequiresClassBuilderAndEnqueue(t *testing.T) {
	const manifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED"/><application><receiver android:name=".BootReceiver"><intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter></receiver></application></manifest>`
	const schedule = `.class public Lapp/Scheduler;
.super Ljava/lang/Object;
.method public static schedule()V
 const-class v0, Lapp/BootWorker;
 new-instance v1, Landroidx/work/OneTimeWorkRequest$Builder;
 invoke-direct {v1,v0}, Landroidx/work/OneTimeWorkRequest$Builder;-><init>(Ljava/lang/Class;)V
 invoke-virtual {v1}, Landroidx/work/OneTimeWorkRequest$Builder;->build()Landroidx/work/OneTimeWorkRequest;
 move-result-object v2
 invoke-virtual {v3,v2}, Landroidx/work/WorkManager;->enqueue(Landroidx/work/WorkRequest;)Landroidx/work/Operation;
 return-void
.end method`
	for _, kind := range []string{"Worker", "CoroutineWorker", "inherited"} {
		for _, variant := range []string{"boot_scheduled", "worker_only", "disconnected_boot", "not_enqueued", "wrong_worker_literal", "sdk_only", "disabled_receiver", "missing_boot_permission"} {
			t.Run(kind+"/"+variant, func(t *testing.T) {
				manifestSource := manifest
				if variant == "missing_boot_permission" {
					manifestSource = strings.Replace(manifestSource, `<uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED"/>`, "", 1)
				}
				if variant == "disabled_receiver" {
					manifestSource = strings.Replace(manifestSource, `android:name=".BootReceiver"`, `android:name=".BootReceiver" android:enabled="false"`, 1)
				}
				r := bankingRegressionResult(manifestSource)
				callback := "doWork()Landroidx/work/ListenableWorker$Result;"
				parent := "androidx/work/" + kind
				if kind == "CoroutineWorker" {
					callback = "doWork(Lkotlin/coroutines/Continuation;)Ljava/lang/Object;"
				}
				if kind == "inherited" {
					parent = "app/BaseWorker"
					bankingDispatchFixture(t, r, "BaseWorker.smali", ".class public abstract Lapp/BaseWorker;\n.super Landroidx/work/Worker;\n.method public "+callback+"\n const/4 v0, 0\n return-object v0\n.end method")
					callback = "constructor <init>()V"
				}
				worker := bankingDispatchFixture(t, r, "Worker.smali", ".class public Lapp/BootWorker;\n.super L"+parent+";\n.method public "+callback+"\n const/4 v0, 0\n return-object v0\n.end method")
				if variant == "sdk_only" {
					worker.IsLibrary = true
				}
				body := schedule
				if variant == "not_enqueued" {
					body = strings.Replace(body, "invoke-virtual {v3,v2}", "# no enqueue {v3,v2}", 1)
				}
				if variant == "wrong_worker_literal" {
					body = strings.Replace(body, "{v1,v0}", "{v1,v9}", 1)
				}
				if variant != "worker_only" {
					bankingDispatchFixture(t, r, "Scheduler.smali", body)
				}
				call := "invoke-static {}, Lapp/Scheduler;->schedule()V"
				if variant == "disconnected_boot" {
					call = ""
				}
				bankingDispatchFixture(t, r, "BootReceiver.smali", ".class public Lapp/BootReceiver;\n.super Landroid/content/BroadcastReceiver;\n.method public onReceive(Landroid/content/Context;Landroid/content/Intent;)V\n "+call+"\n return-void\n.end method")
				item, ok := privilegedOperationsByRule(r)["android.persistence.app_work_manager_worker"]
				if ok != (variant != "sdk_only") {
					t.Fatalf("app worker detected=%v: %+v", ok, item)
				}
				if !ok {
					return
				}
				if item.Kind != finding.KindInventory {
					t.Fatalf("ordinary Worker reported as malware: %+v", item)
				}
				wantSeverity := "info"
				if variant == "boot_scheduled" {
					wantSeverity = "medium"
				}
				if item.Severity != wantSeverity {
					t.Fatalf("got severity %s, want %s: %+v", item.Severity, wantSeverity, item)
				}
				if variant == "boot_scheduled" && !strings.Contains(item.Title, "Boot receiver schedules") {
					t.Fatalf("boot scheduling path missing: %+v", item)
				}
				if variant == "worker_only" && !strings.Contains(item.Title, "implementation") {
					t.Fatalf("unused Worker claimed scheduled: %+v", item)
				}
			})
		}
	}
}
