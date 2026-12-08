package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestManifestReachabilityJoinsSiblingDexWithoutCrossingEmbeddedAPK(t *testing.T) {
	r := types.NewAnalysisResult("")
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application><receiver android:name=".SmsReceiver"/></application></manifest>`}}
	r.Files["classes.dex!/smali/app/SmsReceiver.smali"] = &types.FileAnalysis{SmaliClass: parseCryptoFixture(t, `.class public Lapp/SmsReceiver;
.super Landroid/content/BroadcastReceiver;
.method public onReceive(Landroid/content/Context;Landroid/content/Intent;)V
    invoke-static {}, Lapp/SmsSender;->send()V
    return-void
.end method`)}
	for _, path := range []string{"classes55.dex!/smali/app/SmsSender.smali", "payload.apk!/classes55.dex!/smali/app/SmsSender.smali"} {
		r.Files[path] = &types.FileAnalysis{SmaliClass: parseCryptoFixture(t, `.class public Lapp/SmsSender;
.super Ljava/lang/Object;
.method public static send()V
    invoke-virtual {v0, v1, v2, v3, v4, v5}, Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V
    return-void
.end method`)}
		r.Findings = append(r.Findings, finding.Finding{Locations: []finding.Location{{File: path, Method: "send"}}})
	}
	r.StaticReachability = buildManifestReachability(r)
	annotateReachability(r)
	if r.Findings[0].Reachability.Status != "reachable_static" {
		t.Fatalf("sibling DEX call lost: %+v", r.Findings[0])
	}
	if r.Findings[1].Reachability.Status != "no_static_path_found" {
		t.Fatalf("invented cross-APK path: %+v", r.Findings[1])
	}
}

func TestManifestReachabilityResolvesRegisteredCallbacks(t *testing.T) {
	for _, tc := range []struct {
		name, registration, callback, method string
	}{
		{"firebase_synthetic_lambda", `new-instance v1, Lapp/Service$$ExternalSyntheticLambda0;
    invoke-direct {v1}, Lapp/Service$$ExternalSyntheticLambda0;-><init>()V
    invoke-virtual {v0, v1}, Lcom/google/firebase/database/Query;->addValueEventListener(Lcom/google/firebase/database/ValueEventListener;)Lcom/google/firebase/database/ValueEventListener;`, `.class public Lapp/Service$$ExternalSyntheticLambda0;
.super Ljava/lang/Object;
.implements Lcom/google/firebase/database/ValueEventListener;
.method public onDataChange(Lcom/google/firebase/database/DataSnapshot;)V
    invoke-static {}, Lapp/Service;->collect()V
    return-void
.end method`, "onDataChange"},
		{"async_task", `new-instance v1, Lapp/FetchPublicIPTask;
    invoke-direct {v1}, Lapp/FetchPublicIPTask;-><init>()V
    invoke-virtual {v1, v0}, Landroid/os/AsyncTask;->execute([Ljava/lang/Object;)Landroid/os/AsyncTask;`, `.class public Lapp/FetchPublicIPTask;
.super Landroid/os/AsyncTask;
.method protected doInBackground([Ljava/lang/Object;)Ljava/lang/Object;
    invoke-static {}, Lapp/Service;->collect()V
    return-object v0
.end method`, "doInBackground"},
		{"javascript_bridge", `new-instance v1, Lapp/MainActivity$WebAppInterface;
    invoke-direct {v1}, Lapp/MainActivity$WebAppInterface;-><init>()V
    move-object v2, v1
    invoke-virtual {v0, v2, v3}, Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V`, `.class public Lapp/MainActivity$WebAppInterface;
.super Ljava/lang/Object;
.method public triggerEvent()V
    .annotation runtime Landroid/webkit/JavascriptInterface;
    .end annotation
    invoke-static {}, Lapp/Service;->collect()V
    return-void
.end method
.method public unexposed()V
    return-void
.end method`, "triggerEvent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, state := range []string{"unregistered", "registered", "overwritten_receiver"} {
				registered := state == "registered"
				r := types.NewAnalysisResult("")
				r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application><service android:name=".Service"/></application></manifest>`}}
				registration := tc.registration
				if state == "unregistered" {
					// Constructing a callback object alone must not create these
					// asynchronous or JavaScript dispatch edges.
					lines := strings.Split(registration, "\n")
					registration = strings.Join(lines[:len(lines)-1], "\n")
				}
				if state == "overwritten_receiver" {
					lines := strings.Split(registration, "\n")
					registration = strings.Join(lines[:len(lines)-1], "\n") + "\n    const/4 v1, 0x0\n    const/4 v2, 0x0\n" + lines[len(lines)-1]
				}
				r.Files["classes.dex!/Service.smali"] = &types.FileAnalysis{SmaliClass: parseCryptoFixture(t, `.class public Lapp/Service;
.super Landroid/app/Service;
.method public onCreate()V
    `+registration+`
    return-void
.end method
.method public static collect()V
    return-void
.end method`)}
				r.Files["classes63.dex!/Callback.smali"] = &types.FileAnalysis{SmaliClass: parseCryptoFixture(t, tc.callback)}
				r.Findings = []finding.Finding{{Locations: []finding.Location{{File: "classes63.dex!/Callback.smali", Method: tc.method}}}}
				if tc.name == "javascript_bridge" {
					r.Findings = append(r.Findings, finding.Finding{Locations: []finding.Location{{File: "classes63.dex!/Callback.smali", Method: "unexposed"}}})
				}
				r.StaticReachability = buildManifestReachability(r)
				annotateReachability(r)
				want := "no_static_path_found"
				if registered {
					want = "reachable_static"
				}
				if got := r.Findings[0].Reachability.Status; got != want {
					t.Fatalf("state=%s got %s want %s: %+v", state, got, want, r.StaticReachability)
				}
				if len(r.Findings) > 1 && r.Findings[1].Reachability.Status != "no_static_path_found" {
					t.Fatal("unannotated method was exposed by JavaScript registration")
				}
			}
		})
	}
}

func TestRuleReachabilityFindsCrossFileWitnessAndRetainsDeadHelper(t *testing.T) {
	r := types.NewAnalysisResult("")
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application><receiver android:name=".SmsReceiver"/></application></manifest>`}}
	api := types.Invoke{Class: "android.telephony.SmsManager", Method: "sendTextMessage", SourceLocation: types.SourceLocation{Line: 20}}
	r.Files["classes2.dex!/SmsReceiver.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "app.SmsReceiver", Methods: []types.SmaliMethod{
		{Name: "onReceive", Invokes: []types.Invoke{{Class: "app.SmsReceiver", Method: "sendSMS"}}},
		{Name: "sendSMS", Invokes: []types.Invoke{api}},
	}}}
	r.Files["classes8.dex!/SmsHelper.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "app.SmsHelper", Methods: []types.SmaliMethod{{Name: "unused", Invokes: []types.Invoke{api}}}}}
	loc := finding.Location{File: "classes8.dex!/SmsHelper.smali", Method: "unused"}
	r.Findings = []finding.Finding{{RuleID: "bank_2fa_sms_forward", Provenance: []finding.Provenance{{}}, Locations: []finding.Location{loc}, Evidence: []finding.Evidence{finding.NewEvidence("rule_api_call", "Matched api_call: sendTextMessage", "original", loc)}}}
	r.StaticReachability = buildManifestReachability(r)
	annotateReachability(r)
	if r.Findings[0].Reachability.Status != "reachable_static" || len(r.Findings[0].Evidence) != 2 {
		t.Fatalf("cross-file witness missing: %+v", r.Findings[0])
	}
	if len(r.StaticReachability.MethodPaths[reachKey(loc.File, &r.Files[loc.File].SmaliClass.Methods[0])]) != 0 {
		t.Fatal("dead helper was marked reachable")
	}
	annotateReachability(r)
	if len(r.Findings[0].Evidence) != 2 {
		t.Fatal("reannotation duplicated the independent witness")
	}
}

func TestRuleReachabilityDoesNotSubstituteDifferentAPIOrPayload(t *testing.T) {
	for _, embedded := range []bool{false, true} {
		r := types.NewAnalysisResult("")
		r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application android:name=".App"/></manifest>`}}
		r.Files["App.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "app.App", Methods: []types.SmaliMethod{{Name: "onCreate", Invokes: []types.Invoke{{Class: "android.telephony.SmsManager", Method: "getDefault"}}}}}}
		path := "Helper.smali"
		if embedded {
			path = "payload.apk!/classes.dex!/Helper.smali"
			r.Files["payload.apk!/AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application android:name=".Helper"/></manifest>`}}
		}
		r.Files[path] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "app.Helper", Methods: []types.SmaliMethod{{Name: "onCreate", Invokes: []types.Invoke{{Class: "android.telephony.SmsManager", Method: "sendTextMessage"}}}}}}
		r.Files["Dead.smali"] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "app.Dead", Methods: []types.SmaliMethod{{Name: "send"}}}}
		loc := finding.Location{File: "Dead.smali", Method: "send"}
		r.Findings = []finding.Finding{{Provenance: []finding.Provenance{{}}, Locations: []finding.Location{loc}, Evidence: []finding.Evidence{finding.NewEvidence("rule_api_call", "Matched api_call: SmsManager", "invoke-virtual {v0}, Landroid/telephony/SmsManager;->sendTextMessage()V", loc)}}}
		r.StaticReachability = buildManifestReachability(r)
		annotateReachability(r)
		if r.Findings[0].Reachability.Status != "no_static_path_found" {
			t.Fatalf("embedded=%v: substituted harmless or cross-APK API: %+v", embedded, r.Findings[0])
		}
	}
}
