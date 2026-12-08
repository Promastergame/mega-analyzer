package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

func bankingRegressionResult(manifest string) *types.AnalysisResult {
	r := types.NewAnalysisResult("")
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{Path: "AndroidManifest.xml", XMLData: &types.XMLAnalysis{ManifestSource: manifest}}
	return r
}

func bankingRegressionMethod(r *types.AnalysisResult, path, class string, calls ...types.Invoke) *types.SmaliMethod {
	r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true, SmaliClass: &types.SmaliClass{Name: class, Methods: []types.SmaliMethod{{Name: "collect", ReturnType: "V", Invokes: calls}}}}
	return &r.Files[path].SmaliClass.Methods[0]
}

func bankingFindingsByRule(r *types.AnalysisResult) map[string]finding.Finding {
	out := map[string]finding.Finding{}
	for _, item := range androidBankingBehaviorFindings(r) {
		out[item.RuleID] = item
	}
	return out
}

const bankingRegressionManifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.tencent.mm">
<uses-sdk android:targetSdkVersion="28"/>
<uses-permission android:name="android.permission.INTERNET"/>
<uses-permission android:name="android.permission.RECEIVE_SMS"/>
<uses-permission android:name="android.permission.ACCESS_NOTIFICATION_POLICY"/>
<uses-permission android:name="android.permission.ACCESS_NOTIFICATIONS"/>
<uses-permission android:name="android.permission.SEND_SMS_NO_CONFIRMATION"/>
<uses-permission android:name="android.permission.WRITE_SMS"/>
<uses-permission android:name="android.permission.BROADCAST_SMS"/>
<uses-permission android:name="android.permission.PROCESS_OUTGOING_CALLS"/>
<uses-permission android:name="android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"/>
<uses-permission android:name="android.permission.POST_NOTIFICATIONS"/>
<application android:label="mParivahan" android:name="com.tutorial.tech.Science.SketchApplication">
<activity android:name="com.tutorial.tech.Science.MainActivity"/>
<service android:name="com.tutorial.tech.Science.Listener" android:permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"/>
<receiver android:name="com.tutorial.tech.Science.BootReceiver"><intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter></receiver>
</application></manifest>`

func TestAndroidBankingCorrelationsPreserveResourceEndpointAndAppWitnesses(t *testing.T) {
	r := bankingRegressionResult(bankingRegressionManifest)
	r.Files["res/values/strings.xml"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{{URL: "https://fixture-mparivahan.firebaseio.com", Line: 62, Source: "string/firebase_database_url"}}}
	bankingRegressionMethod(r, "SmsReceiver.smali", "Lcom/tutorial/tech/Science/SmsReceiver;", types.Invoke{Class: "Landroid/telephony/SmsMessage;", Method: "getDisplayMessageBody"})
	m := bankingRegressionMethod(r, "MyService.smali", "Lcom/tutorial/tech/Science/MyService;",
		types.Invoke{Class: "Lcom/google/firebase/database/DatabaseReference;", Method: "setValue"},
		types.Invoke{Class: "Lcom/google/firebase/database/Query;", Method: "addValueEventListener"},
		types.Invoke{Class: "Landroid/telephony/TelephonyManager;", Method: "getLine1Number"},
		types.Invoke{Class: "Ljava/util/Map;", Method: "put"},
		types.Invoke{Class: "Landroid/app/AlarmManager;", Method: "setExact"},
		types.Invoke{Class: "Landroid/content/Context;", Method: "startService"},
		types.Invoke{Class: "Landroid/app/NotificationManager;", Method: "setInterruptionFilter"})
	m.StringConsts = []types.StringConstant{{Value: "android_id"}, {Value: "deviceID"}, {Value: "modelName"}, {Value: "batteryPercentage"}}
	items := bankingFindingsByRule(r)
	for _, rule := range []string{"android.masquerading.known_package_brand_mismatch", "android.evasion.hidden_launcher_sensitive_background", "android.firebase.sensitive_data_channel", "android.firebase.possible_c2", "android.notifications.suppression_capability", "android.persistence.boot_alarm_service", "android.collection.device_sim_profile", "android.evasion.legacy_target_modern_permissions", "android.telephony.aggressive_permission_declarations"} {
		item, ok := items[rule]
		if !ok || len(item.Evidence) == 0 || item.Explanation == nil || len(item.Explanation.Limitations) == 0 {
			t.Fatalf("missing bounded evidence for %s: %+v", rule, item)
		}
	}
	channel := items["android.firebase.sensitive_data_channel"]
	if channel.Severity != "high" || channel.Kind != finding.KindMalware || channel.Locations[0].File != "res/values/strings.xml" || channel.Locations[0].Line != 62 || !strings.Contains(channel.Evidence[0].Snippet, "fixture-mparivahan.firebaseio.com") {
		t.Fatalf("resource endpoint not preserved: %+v", channel)
	}
	perms := items["android.telephony.aggressive_permission_declarations"]
	if perms.Kind != finding.KindInventory || !strings.Contains(perms.Description, "prevent") {
		t.Fatalf("privileged declaration mistaken for a grant: %+v", perms)
	}
}

func TestAndroidBankingFirebaseSDKAndConfigurationAreNotC2(t *testing.T) {
	r := bankingRegressionResult(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.backup"><application android:label="Backup"/></manifest>`)
	r.Files["res/values/strings.xml"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{{URL: "https://ordinary-backup.firebaseio.com"}}}
	bankingRegressionMethod(r, "FirebaseSDK.smali", "Lcom/google/firebase/database/DatabaseReference;", types.Invoke{Class: "Lcom/google/firebase/database/DatabaseReference;", Method: "setValue"})
	r.Files["FirebaseSDK.smali"].IsLibrary = true
	if got := androidBankingBehaviorFindings(r); len(got) != 0 {
		t.Fatalf("SDK/configuration-only app became a threat: %+v", got)
	}
	bankingRegressionMethod(r, "Backup.smali", "Lcom/example/backup/Backup;", types.Invoke{Class: "Lcom/google/firebase/database/DatabaseReference;", Method: "setValue"}, types.Invoke{Class: "Landroid/telephony/TelephonyManager;", Method: "getLine1Number"})
	items := bankingFindingsByRule(r)
	if item := items["android.firebase.sensitive_data_channel"]; item.Kind != finding.KindInventory || item.Severity != "info" {
		t.Fatalf("ordinary backup capability became malware: %+v", item)
	}
	if _, ok := items["android.firebase.possible_c2"]; ok {
		t.Fatal("backup app classified as C2")
	}
}

func TestAndroidBankingIdentityAndLauncherNegativeControls(t *testing.T) {
	for _, tc := range []struct{ name, old, replacement string }{
		{"owner_brand", `android:label="mParivahan"`, `android:label="WeChat 微信"`},
		{"unknown_id", `package="com.tencent.mm"`, `package="com.example.renamed"`},
		{"unresolved_label", `android:label="mParivahan"`, `android:label="@string/app_name"`},
		{"ordinary_rename", `android:label="mParivahan"`, `android:label="My messenger"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bankingRegressionResult(strings.ReplaceAll(bankingRegressionManifest, tc.old, tc.replacement))
			items := bankingFindingsByRule(r)
			if _, found := items["android.masquerading.known_package_brand_mismatch"]; found {
				t.Fatalf("insufficient identity mismatch: %+v", items)
			}
			if _, found := items["android.evasion.hidden_launcher_sensitive_background"]; found {
				t.Fatal("no-launcher service-only app escalated without independent behavior")
			}
		})
	}
	r := bankingRegressionResult(strings.Replace(bankingRegressionManifest, `<activity android:name="com.tutorial.tech.Science.MainActivity"/>`, `<activity android:name="com.tutorial.tech.Science.MainActivity"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>`, 1))
	if _, found := bankingFindingsByRule(r)["android.evasion.hidden_launcher_sensitive_background"]; found {
		t.Fatal("declared launcher reported hidden")
	}
}

func TestAndroidPaymentAssetRequiresActualSensitiveInputsAndBridge(t *testing.T) {
	for _, tc := range []struct {
		name, html string
		want       bool
	}{
		{"card_bridge", `<form><input name="card_number"><input name="cvv"><button onclick="Android.triggerEvent()">Pay</button></form>`, true},
		{"login_only", `<input name="password"><script>Android.login()</script>`, false},
		{"payment_without_bridge", `<input name="card_number"><input name="cvv">`, false},
		{"help_text", `Example card_number cvv Android.triggerEvent()`, false},
		{"commented_form", `<!-- <input name="card_number"><input name="cvv"><script>Android.triggerEvent()</script> -->`, false},
		{"attribute_help", `<input name="search" title="card_number"><input name="other" data-help="cvv"><script>Android.submit()</script>`, false},
		{"data_attributes", `<input data-name="cardnumber"><input data-name="cvv"><script>Android.submit()</script>`, false},
		{"script_comment", `<input name="cardnumber"><input name="cvv"><script>/* Android.submit() */</script>`, false},
		{"script_string", `<input name="cardnumber"><input name="cvv"><script>var help = "Android.submit()";</script>`, false},
		{"url_then_script", `<input name="cardnumber"><input name="cvv"><script>var img = "https://example.org/icon.png"; Android.submit();</script>`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := createDetectorCtx("assets/method.html", []byte(tc.html), types.FileTypeText)
			fa := &types.FileAnalysis{Path: "assets/method.html"}
			d := NewVulnAndroidSurfaceDetector()
			if !d.SupportsFile(types.FileTypeText, fa.Path) {
				t.Fatal("HTML asset excluded")
			}
			d.Detect(ctx, fa)
			if (len(fa.Matches) > 0) != tc.want {
				t.Fatalf("matches=%+v want=%v", fa.Matches, tc.want)
			}
			if tc.want && (fa.Matches[0].Metadata["finding_kind"] != "inventory" || fa.Matches[0].Severity != types.SeverityInfo) {
				t.Fatalf("standalone legitimate payment UI overclaimed: %+v", fa.Matches)
			}
			if tc.want {
				fa.Matches = nil // scored/filtered projections are not the parser fact
				r := types.NewAnalysisResult("")
				r.Files[fa.Path] = fa
				item := bankingFindingsByRule(r)["android.asset.payment_form_native_bridge"]
				if item.RuleID == "" || item.Kind != finding.KindInventory || item.Severity != "info" || len(item.Evidence) != 1 {
					t.Fatalf("filtered HTML source fact disappeared or gained risk: %+v", item)
				}
			}
		})
	}
}

func TestAndroidBankingPaymentTelemetryNeedsIndependentMalwareContext(t *testing.T) {
	r := bankingRegressionResult(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.payment"><application android:label="Payment"/></manifest>`)
	bankingRegressionMethod(r, "Payment.smali", "Lcom/example/payment/Payment;", types.Invoke{Class: "Landroid/telephony/TelephonyManager;", Method: "getLine1Number"}, types.Invoke{Class: "Landroid/webkit/WebView;", Method: "loadDataWithBaseURL"}, types.Invoke{Class: "Landroid/webkit/WebView;", Method: "addJavascriptInterface"})
	html := `<input name="cardnumber"><input autocomplete="cc-csc"><script>Android.submit()</script>`
	ctx := createDetectorCtx("assets/method.html", []byte(html), types.FileTypeText)
	asset := &types.FileAnalysis{Path: "assets/method.html"}
	NewVulnAndroidSurfaceDetector().Detect(ctx, asset)
	r.Files[asset.Path] = asset
	item := bankingFindingsByRule(r)["android.phishing.payment_webview_sensitive_collection"]
	if item.RuleID == "" || item.Kind != finding.KindInventory || item.Severity != "info" {
		t.Fatalf("ordinary payment and anti-fraud telemetry became malware: %+v", item)
	}
}

func TestAndroidBankingEmbeddedApplicationCannotDonateBehaviorOrLabel(t *testing.T) {
	manifest := strings.Replace(bankingRegressionManifest, `android:label="mParivahan"`, `android:label="WeChat"`, 1)
	r := bankingRegressionResult(manifest)
	childManifest := "assets/child.apk!/AndroidManifest.xml"
	r.Files[childManifest] = &types.FileAnalysis{Path: childManifest, XMLData: &types.XMLAnalysis{ManifestSource: bankingRegressionManifest}, Matches: []types.Match{{Categorized: types.Categorized{Category: types.CategoryManifestInfo}, Context: "Application label", Pattern: "mParivahan"}}}
	bankingRegressionMethod(r, "assets/child.apk!/classes.dex!/smali/app/Sms.smali", "Lapp/Sms;", types.Invoke{Class: "Landroid/telephony/SmsMessage;", Method: "getDisplayMessageBody"}, types.Invoke{Class: "Lcom/google/firebase/database/DatabaseReference;", Method: "setValue"})
	r.Files["res/values/strings.xml"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{{URL: "https://outer.firebaseio.com"}}}
	for repeat := 0; repeat < 10; repeat++ {
		items := bankingFindingsByRule(r)
		for _, rule := range []string{"android.masquerading.known_package_brand_mismatch", "android.firebase.sensitive_data_channel", "android.firebase.possible_c2", "android.evasion.hidden_launcher_sensitive_background"} {
			if _, ok := items[rule]; ok {
				t.Fatalf("embedded app donated evidence for %s: %+v", rule, items[rule])
			}
		}
	}
}

func TestAndroidBankingSiblingDEXCanSupplyOuterAppEvidence(t *testing.T) {
	r := bankingRegressionResult(bankingRegressionManifest)
	r.Files["res/values/strings.xml"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{{URL: "https://fixture.firebaseio.com"}}}
	bankingRegressionMethod(r, "classes6.dex!/smali/app/Sms.smali", "Lapp/Sms;", types.Invoke{Class: "Landroid/telephony/SmsMessage;", Method: "getDisplayMessageBody"})
	bankingRegressionMethod(r, "classes63.dex!/smali/app/Repo.smali", "Lapp/Repo;", types.Invoke{Class: "Lcom/google/firebase/database/DatabaseReference;", Method: "setValue"})
	if item := bankingFindingsByRule(r)["android.firebase.sensitive_data_channel"]; item.RuleID == "" || item.Kind != finding.KindMalware {
		t.Fatalf("sibling DEX evidence excluded from installed app: %+v", item)
	}
}

func TestUSSDForwardingIntentRequiresLinkedTelephonySink(t *testing.T) {
	for _, tc := range []struct {
		name, action string
		launch, want bool
	}{
		{"call", "android.intent.action.CALL", true, true},
		{"dial_requires_user_action", "android.intent.action.DIAL", true, false},
		{"unlaunched_intent", "android.intent.action.CALL", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult("")
			m := bankingRegressionMethod(r, "Forwarder.smali", "Lapp/Forwarder;", types.Invoke{Class: "Landroid/net/Uri;", Method: "parse"}, types.Invoke{Class: "Landroid/content/Intent;", Method: "<init>"})
			m.StringConsts = []types.StringConstant{{Value: "tel:**21*12345#"}, {Value: tc.action}}
			if tc.launch {
				m.Invokes = append(m.Invokes, types.Invoke{Class: "Landroid/content/Context;", Method: "startActivity", Params: "Landroid/content/Intent;"})
			}
			ctx := newSourceRuleContext()
			appendUSSDForwardingFacts(ctx, r)
			if ctx.Facts[linkedUSSDForwardingFact] != tc.want {
				t.Fatalf("facts=%+v want=%v", ctx.Facts, tc.want)
			}
		})
	}
}

func TestAndroidBankingBridgeFollowsExactHelpersWithoutBorrowingUnrelatedSinks(t *testing.T) {
	for _, tc := range []struct {
		name       string
		linked     bool
		annotation bool
		want       bool
	}{
		{"delegated_sms", true, true, true},
		{"unrelated_helper", false, true, false},
		{"unexposed_method", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bankingRegressionResult(`<manifest package="app.bridge"><application/></manifest>`)
			m := bankingRegressionMethod(r, "Bridge.smali", "Lapp/Bridge;")
			m.Name, m.Access = "triggerEvent", types.AccessPublic
			if tc.annotation {
				m.Body = []string{".annotation runtime Landroid/webkit/JavascriptInterface;", ".end annotation"}
			}
			if tc.linked {
				m.Invokes = []types.Invoke{{Class: "Lapp/SmsHelper;", Method: "collect", ReturnType: "V"}}
			}
			bankingRegressionMethod(r, "SmsHelper.smali", "Lapp/SmsHelper;", types.Invoke{Class: "Landroid/telephony/SmsManager;", Method: "sendTextMessage"})
			items := bankingFindingsByRule(r)
			item, ok := items["android.webview.bridge_delegated_native_capability"]
			if ok != tc.want {
				t.Fatalf("bridge sinks=%+v want=%v", item, tc.want)
			}
			if ok && (item.Kind != finding.KindInventory || !strings.Contains(item.Evidence[0].Snippet, "triggerEvent") || !strings.Contains(item.Evidence[0].Snippet, "sendTextMessage")) {
				t.Fatalf("exact bridge helper path lost or execution overclaimed: %+v", item)
			}
		})
	}
}

func TestAndroidBankingFullPipelinePreservesResourceIOCAndIdentityAfterFiltering(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"AndroidManifest.xml":    bankingRegressionManifest,
		"res/values/strings.xml": `<resources><string name="firebase_database_url">https://fixture-mparivahan.firebaseio.com</string></resources>`,
		"assets/method.html":     `<input name="cardnumber"><input name="cvv"><script>Android.triggerEvent()</script>`,
		"smali/com/tutorial/tech/Science/SmsReceiver.smali": `.class public Lcom/tutorial/tech/Science/SmsReceiver;
.super Landroid/content/BroadcastReceiver;
.method public onReceive(Landroid/content/Context;Landroid/content/Intent;)V
    .locals 2
    invoke-virtual {v0}, Landroid/telephony/SmsMessage;->getDisplayMessageBody()Ljava/lang/String;
    move-result-object v1
    return-void
.end method`,
		"smali/com/tutorial/tech/Science/MyService.smali": `.class public Lcom/tutorial/tech/Science/MyService;
.super Landroid/app/Service;
.method public onCreate()V
    .locals 3
    invoke-virtual {v0, v1}, Lcom/google/firebase/database/DatabaseReference;->setValue(Ljava/lang/Object;)Lcom/google/android/gms/tasks/Task;
    invoke-virtual {v0, v1}, Lcom/google/firebase/database/Query;->addValueEventListener(Lcom/google/firebase/database/ValueEventListener;)Lcom/google/firebase/database/ValueEventListener;
    invoke-virtual {v0}, Landroid/telephony/TelephonyManager;->getLine1Number()Ljava/lang/String;
    return-void
.end method`,
		"smali/com/tutorial/tech/Science/MainActivity.smali": `.class public Lcom/tutorial/tech/Science/MainActivity;
.super Landroid/app/Activity;
.method public setupWebView()V
    .locals 3
    const-string v2, "Android"
    invoke-virtual {v0, v1, v2}, Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V
    const-string v1, "file:///android_asset/method.html"
    invoke-virtual {v0, v1}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V
    return-void
.end method`,
	}
	for rel, content := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := leanPipelineConfig(t)
	cfg.FPFilter.Enabled = true
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	byRule := map[string]finding.Finding{}
	var malware int
	for _, item := range r.Findings {
		byRule[item.RuleID] = item
		if item.Kind == finding.KindMalware {
			malware++
		}
	}
	for _, rule := range []string{"android.masquerading.known_package_brand_mismatch", "android.firebase.sensitive_data_channel", "android.firebase.possible_c2", "android.evasion.hidden_launcher_sensitive_background", "android.phishing.payment_webview_sensitive_collection"} {
		if item, ok := byRule[rule]; !ok || item.Kind != finding.KindMalware {
			t.Fatalf("aggregate %s lost after full pipeline/filter: %+v; files=%+v", rule, item, r.Files)
		}
	}
	if malware == 0 || r.FindingsByKind[finding.KindMalware] != malware {
		t.Fatalf("aggregate findings absent from counters: malware=%d counters=%+v", malware, r.FindingsByKind)
	}
	view := report.NewViewBuilder(r, report.DefaultOptions()).BuildHTMLView(report.DefaultHTMLOptions())
	found := false
	for _, item := range view.Report.TypedFindings {
		found = found || item.RuleID == "android.firebase.sensitive_data_channel"
	}
	if !found {
		t.Fatal("final report lost Firebase correlation")
	}
}

func TestUSSDForwardingDoesNotBorrowDuplicateEmbeddedClassSink(t *testing.T) {
	for _, embedded := range []bool{true, false} {
		r := types.NewAnalysisResult("")
		m := bankingRegressionMethod(r, "classes.dex!/smali/app/Forwarder.smali", "Lapp/Forwarder;")
		m.StringConsts = []types.StringConstant{{Value: "**21*12345#"}}
		m.Invokes = []types.Invoke{{Class: "Lapp/Forwarder;", Method: "activate", ReturnType: "V"}}
		path := "classes6.dex!/smali/app/Forwarder.smali"
		if embedded {
			path = "assets/child.apk!/classes.dex!/smali/app/Forwarder.smali"
		}
		sink := bankingRegressionMethod(r, path, "Lapp/Forwarder;", types.Invoke{Class: "Landroid/telephony/TelephonyManager;", Method: "sendUssdRequest"})
		sink.Name = "activate"
		ctx := newSourceRuleContext()
		appendUSSDForwardingFacts(ctx, r)
		if ctx.Facts[linkedUSSDForwardingFact] == embedded {
			t.Fatalf("embedded=%v linked=%v (embedded classes must not donate sinks; siblings can)", embedded, ctx.Facts[linkedUSSDForwardingFact])
		}
	}
}

func TestAndroidBankingSourceRetentionDoesNotRequireExistingMatches(t *testing.T) {
	r := types.NewAnalysisResult("")
	m := bankingRegressionMethod(r, "Profile.smali", "Lapp/Profile;", types.Invoke{Class: "Ljava/util/Map;", Method: "put"})
	m.StringConsts = []types.StringConstant{{Value: "deviceID"}, {Value: "modelName"}, {Value: "batteryPercentage"}}
	if !hasBankingBehaviorSources(r.Files["Profile.smali"]) {
		t.Fatal("structured device profile discarded before correlation")
	}
	bankingRegressionMethod(r, "Starter.smali", "Lapp/Starter;", types.Invoke{Class: "Landroid/content/Context;", Method: "startService", Params: "Landroid/content/Intent;"})
	if !hasBankingBehaviorSources(r.Files["Starter.smali"]) {
		t.Fatal("service-start source discarded before correlation")
	}
	bankingRegressionMethod(r, "OrdinaryMap.smali", "Lapp/OrdinaryMap;", types.Invoke{Class: "Ljava/util/Map;", Method: "put"})
	if hasBankingBehaviorSources(r.Files["OrdinaryMap.smali"]) {
		t.Fatal("ordinary Map.put retained as banking evidence")
	}
}

func TestAndroidBankingFindsOTPNotificationSuppressionOnlyWithContentAndCancel(t *testing.T) {
	r := bankingRegressionResult(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.test"><application/></manifest>`)
	path := "smali/app/dujavtainhyy.smali"
	r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true, SmaliClass: &types.SmaliClass{
		Name: "Lapp/dujavtainhyy;", SuperClass: "Landroid/service/notification/NotificationListenerService;", IsAppCode: true,
		Methods: []types.SmaliMethod{{Name: "onNotificationPosted", StringConsts: []types.StringConstant{
			{Value: "OTP"}, {Value: "android.title"}, {Value: "android.text"},
		}, Invokes: []types.Invoke{{Class: "Lapp/dujavtainhyy;", Method: "cancelNotification"}}}},
	}}
	item, ok := bankingFindingsByRule(r)["android.otp.notification_content_suppression"]
	if !ok || item.Severity != "high" || item.Kind != finding.KindMalware || len(item.Evidence) < 4 || item.Explanation == nil {
		t.Fatalf("OTP content handling and cancellation were not correlated: %+v", item)
	}

	// Some listeners inspect Notification.extras through the notification
	// object without retaining the standard android.title/android.text keys.
	// An OTP marker, notification-object read and cancellation in the same
	// listener method still form a concrete suppression path.
	objectRead := bankingRegressionResult(`<manifest package="com.example.test"><application/></manifest>`)
	objectRead.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true, SmaliClass: &types.SmaliClass{
		Name: "Lapp/dujavtainhyy;", SuperClass: "Landroid/service/notification/NotificationListenerService;", IsAppCode: true,
		Methods: []types.SmaliMethod{{Name: "onNotificationPosted", StringConsts: []types.StringConstant{{Value: "OTP"}}, Invokes: []types.Invoke{
			{Class: "Landroid/service/notification/StatusBarNotification;", Method: "getNotification"},
			{Class: "Lapp/dujavtainhyy;", Method: "cancelNotification"},
		}}},
	}}
	if got, found := bankingFindingsByRule(objectRead)["android.otp.notification_content_suppression"]; !found || got.Severity != "high" {
		t.Fatalf("OTP marker + notification-object read + cancel was missed: %+v", got)
	}

	// Obfuscated Kotlin listeners can keep the marker in <clinit> while the
	// callback reads extras and cancels the notification.
	classMarker := bankingRegressionResult(`<manifest package="com.example.test"><application/></manifest>`)
	classMarker.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true, SmaliClass: &types.SmaliClass{
		Name: "Lapp/dujavtainhyy;", SuperClass: "Landroid/service/notification/NotificationListenerService;", IsAppCode: true,
		Methods: []types.SmaliMethod{
			{Name: "<clinit>", StringConsts: []types.StringConstant{{Value: "OTP", Line: 12}}},
			{Name: "onNotificationPosted", Invokes: []types.Invoke{
				{Class: "Landroid/service/notification/StatusBarNotification;", Method: "getNotification"},
				{Class: "Lapp/dujavtainhyy;", Method: "cancelNotification"},
			}},
		},
	}}
	if got, found := bankingFindingsByRule(classMarker)["android.otp.notification_content_suppression"]; !found || got.Severity != "high" {
		t.Fatalf("class-level OTP marker + callback notification read/cancel was missed: %+v", got)
	}

	for _, tc := range []struct {
		name    string
		strings []types.StringConstant
		cancel  bool
	}{
		{"otp marker without notification text", []types.StringConstant{{Value: "OTP"}}, true},
		{"notification text without otp marker", []types.StringConstant{{Value: "android.title"}, {Value: "android.text"}}, true},
		{"otp content without cancellation", []types.StringConstant{{Value: "OTP"}, {Value: "android.title"}, {Value: "android.text"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			negative := bankingRegressionResult(`<manifest package="com.example.test"><application/></manifest>`)
			method := types.SmaliMethod{Name: "onNotificationPosted", StringConsts: tc.strings}
			if tc.cancel {
				method.Invokes = []types.Invoke{{Class: "Lapp/dujavtainhyy;", Method: "cancelNotification"}}
			}
			negative.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true, SmaliClass: &types.SmaliClass{
				Name: "Lapp/dujavtainhyy;", SuperClass: "Landroid/service/notification/NotificationListenerService;", IsAppCode: true,
				Methods: []types.SmaliMethod{method},
			}}
			if got, found := bankingFindingsByRule(negative)["android.otp.notification_content_suppression"]; found {
				t.Fatalf("incomplete OTP-suppression chain reported: %+v", got)
			}
		})
	}
}

func TestAndroidBankingFindsSMSInboxAccessWithBoundedSeverity(t *testing.T) {
	r := bankingRegressionResult(`<manifest package="com.example.test"><application/></manifest>`)
	path := "smali/app/SmsRepository.smali"
	method := bankingRegressionMethod(r, path, "Lapp/SmsRepository;",
		types.Invoke{Class: "Landroid/content/ContentResolver;", Method: "query"},
		types.Invoke{Class: "Landroid/telephony/SmsManager;", Method: "sendMultipartTextMessage"})
	method.StringConsts = []types.StringConstant{{Value: "content://sms/inbox", Line: 14}}
	item, ok := bankingFindingsByRule(r)["android.sms.content_collection"]
	if !ok || item.Severity != "info" || item.Kind != finding.KindInventory || len(item.Evidence) < 2 {
		t.Fatalf("SMS content access inventory missing or overclaimed: %+v", item)
	}

	// Ordinary messaging code may read and send SMS and retain a remote endpoint;
	// this stays inventory without an explicit exfiltration routine marker.
	benign := bankingRegressionResult(`<manifest package="com.example.messaging"><application/></manifest>`)
	ordinary := bankingRegressionMethod(benign, "smali/app/MessageSync.smali", "Lapp/MessageSync;",
		types.Invoke{Class: "Landroid/content/ContentResolver;", Method: "query"},
		types.Invoke{Class: "Landroid/telephony/SmsManager;", Method: "sendTextMessage"})
	ordinary.StringConsts = []types.StringConstant{{Value: "content://sms/inbox"}}
	benign.Files["res/values/strings.xml"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{{URL: "https://ordinary-messaging.firebaseio.com"}}}
	item = bankingFindingsByRule(benign)["android.sms.content_collection"]
	if item.Severity != "info" || item.Kind != finding.KindInventory {
		t.Fatalf("generic messaging provider and server references should not become malware: %+v", item)
	}

	// A descriptive SMS-to-server routine alongside provider access is retained
	// as a higher-risk indicator, while still below a source-to-sink proof.
	bankingRegressionMethod(r, "smali/app/SmsContactsCommandHandler$syncSmsToServer$1.smali", "Lapp/SmsContactsCommandHandler$syncSmsToServer$1;", types.Invoke{Class: "Lokhttp3/OkHttpClient;", Method: "newCall"})
	item = bankingFindingsByRule(r)["android.sms.content_collection"]
	if item.Severity != "high" || item.Kind != finding.KindMalware {
		t.Fatalf("explicit SMS-to-server capability not elevated: %+v", item)
	}

	// Coroutine upload handlers often delegate networking to app-owned wrappers.
	// Follow the exact helper call to a recognized transport API, while keeping
	// the source and sink evidence independently visible.
	delegated := bankingRegressionResult(`<manifest package="com.example.messaging"><application/></manifest>`)
	reader := bankingRegressionMethod(delegated, "smali/app/SmsRepository.smali", "Lapp/SmsRepository;", types.Invoke{Class: "Landroid/content/ContentResolver;", Method: "query"})
	reader.StringConsts = []types.StringConstant{{Value: "content://sms/inbox"}}
	rootPath := "smali/app/SmsContactsCommandHandler$syncSmsToServer$1.smali"
	rootClass := &types.SmaliClass{Name: "Lapp/SmsContactsCommandHandler$syncSmsToServer$1;", IsAppCode: true, Methods: []types.SmaliMethod{{
		Name: "invokeSuspend", ReturnType: "V", Invokes: []types.Invoke{{Class: "Lapp/NetworkManager;", Method: "sendSms", Params: "Ljava/lang/String;", ReturnType: "V", Line: 42}},
	}}}
	delegated.Files[rootPath] = &types.FileAnalysis{Path: rootPath, IsAppCode: true, SmaliClass: rootClass}
	networkPath := "smali/app/NetworkManager.smali"
	networkClass := &types.SmaliClass{Name: "Lapp/NetworkManager;", IsAppCode: true, Methods: []types.SmaliMethod{{
		Name: "sendSms", Params: "Ljava/lang/String;", ReturnType: "V", Invokes: []types.Invoke{{Class: "Lokhttp3/OkHttpClient;", Method: "newCall", Line: 73}},
	}}}
	delegated.Files[networkPath] = &types.FileAnalysis{Path: networkPath, IsAppCode: true, SmaliClass: networkClass}
	item, ok = bankingFindingsByRule(delegated)["android.sms.content_collection"]
	if !ok || item.Severity != "high" || item.Kind != finding.KindMalware || len(item.Evidence) < 3 {
		t.Fatalf("delegated SMS server-sync network call was not correlated: %+v", item)
	}

	noSink := bankingRegressionResult(`<manifest package="com.example.messaging"><application/></manifest>`)
	reader = bankingRegressionMethod(noSink, "smali/app/SmsRepository.smali", "Lapp/SmsRepository;", types.Invoke{Class: "Landroid/content/ContentResolver;", Method: "query"})
	reader.StringConsts = []types.StringConstant{{Value: "content://sms/inbox"}}
	noSink.Files[rootPath] = &types.FileAnalysis{Path: rootPath, IsAppCode: true, SmaliClass: &types.SmaliClass{Name: "Lapp/SmsContactsCommandHandler$syncSmsToServer$1;", IsAppCode: true, Methods: []types.SmaliMethod{{
		Name: "invokeSuspend", ReturnType: "V", Invokes: []types.Invoke{{Class: "Lapp/NetworkManager;", Method: "sendSms", Params: "Ljava/lang/String;", ReturnType: "V"}},
	}}}}
	noSink.Files[networkPath] = &types.FileAnalysis{Path: networkPath, IsAppCode: true, SmaliClass: &types.SmaliClass{Name: "Lapp/NetworkManager;", IsAppCode: true, Methods: []types.SmaliMethod{{
		Name: "sendSms", Params: "Ljava/lang/String;", ReturnType: "V", Invokes: []types.Invoke{{Class: "Ljava/lang/String;", Method: "valueOf"}},
	}}}}
	if item, ok = bankingFindingsByRule(noSink)["android.sms.content_collection"]; !ok || item.Severity != "info" || item.Kind != finding.KindInventory {
		t.Fatalf("delegated upload name without a network sink must stay informational: %+v", item)
	}

	// An SMS-like URI without a corresponding provider query is only a string,
	// and must not be treated as message collection.
	negative := bankingRegressionResult(`<manifest package="com.example.test"><application/></manifest>`)
	message := bankingRegressionMethod(negative, path, "Lapp/SmsRepository;")
	message.StringConsts = []types.StringConstant{{Value: "content://sms/inbox"}}
	if got, found := bankingFindingsByRule(negative)["android.sms.content_collection"]; found {
		t.Fatalf("URI literal without query became SMS collection: %+v", got)
	}

	// One-sided elevated indicators do not inherit the other sample's context.
	oneSided := bankingRegressionResult(`<manifest package="com.example.messaging"><application/></manifest>`)
	uploadName := "smali/app/SmsUploader$syncSmsToServer$1.smali"
	oneSided.Files[uploadName] = &types.FileAnalysis{Path: uploadName, IsAppCode: true, SmaliClass: &types.SmaliClass{Name: "Lapp/SmsUploader$syncSmsToServer$1;", IsAppCode: true, Methods: []types.SmaliMethod{{Name: "invokeSuspend"}}}}
	if got, found := bankingFindingsByRule(oneSided)["android.sms.content_collection"]; found {
		t.Fatalf("upload name without provider access became SMS collection: %+v", got)
	}
}

func TestSMSUploadEscalationFollowsScheduledCoroutineCallback(t *testing.T) {
	r := bankingRegressionResult(`<manifest package="com.example.test"><application/></manifest>`)
	reader := bankingRegressionMethod(r, "smali/app/SmsRepository.smali", "Lapp/SmsRepository;", types.Invoke{Class: "Landroid/content/ContentResolver;", Method: "query"})
	reader.StringConsts = []types.StringConstant{{Value: "content://sms/inbox"}}
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "apk", SHA256: "embedded-apk", Metadata: map[string]string{"source_path": "assets/payload.apk"}},
		{Kind: "dex", SHA256: "embedded-dex", Metadata: map[string]string{"parent_sha256": "embedded-apk"}},
	}}
	manifestPath := "assets/payload.apk!/AndroidManifest.xml"
	r.Files[manifestPath] = &types.FileAnalysis{Path: manifestPath, XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="com.example.payload"><application/></manifest>`}}

	embeddedFile := func(path string, class *types.SmaliClass) {
		class.IsLibrary = true
		for i := range class.Methods {
			class.Methods[i].LineStart = 10
		}
		r.Files[path] = &types.FileAnalysis{Path: path, Hash: "embedded-dex", IsLibrary: true, SmaliClass: class}
	}

	rootPath := "recovered_code/embedded-dex.dex#code/com/example/payload/service/modules/command/SmsContactsCommandHandler$syncSmsToServer$1.smali"
	rootClass := "com.example.payload.service.modules.command.SmsContactsCommandHandler$syncSmsToServer$1"
	root := &types.SmaliClass{Name: rootClass, Methods: []types.SmaliMethod{{
		Name: "invokeSuspend", Params: "Ljava/lang/Object;", ReturnType: "Ljava/lang/Object;",
		Invokes: []types.Invoke{{Class: "Lcom/example/payload/service/modules/NetworkManager;", Method: "upload", Params: "Ljava/util/List;", ReturnType: "V", Line: 42}},
	}}}
	embeddedFile(rootPath, root)

	callbackClass := "Lcom/example/payload/service/modules/NetworkManager$uploadSms$2;"
	helperPath := "recovered_code/embedded-dex.dex#code/com/example/payload/service/modules/NetworkManager.smali"
	helper := &types.SmaliClass{Name: "com.example.payload.service.modules.NetworkManager", Methods: []types.SmaliMethod{{
		Name: "upload", Params: "Ljava/util/List;", ReturnType: "V", LineStart: 10,
		Body: []string{
			".method public upload(Ljava/util/List;)V",
			"    new-instance v0, Lcom/example/payload/service/modules/NetworkManager$uploadSms$2;",
			"    invoke-direct {v0}, Lcom/example/payload/service/modules/NetworkManager$uploadSms$2;-><init>()V",
			"    invoke-static {v1, v0}, Lkotlinx/coroutines/BuildersKt;->launch(Lkotlinx/coroutines/CoroutineScope;Lkotlin/jvm/functions/Function2;)V",
			"    return-void",
		},
		Invokes: []types.Invoke{
			{Class: callbackClass, Method: "<init>", ReturnType: "V", Registers: []string{"v0"}, Line: 12},
			{Class: "Lkotlinx/coroutines/BuildersKt;", Method: "launch", Params: "Lkotlinx/coroutines/CoroutineScope;Lkotlin/jvm/functions/Function2;", ReturnType: "V", Registers: []string{"v1", "v0"}, Line: 13},
		},
	}}}
	embeddedFile(helperPath, helper)

	callbackPath := "recovered_code/embedded-dex.dex#code/com/example/payload/service/modules/NetworkManager$uploadSms$2.smali"
	callback := &types.SmaliClass{Name: "com.example.payload.service.modules.NetworkManager$uploadSms$2", Methods: []types.SmaliMethod{{
		Name: "invokeSuspend", Params: "Ljava/lang/Object;", ReturnType: "Ljava/lang/Object;",
		Invokes: []types.Invoke{{Class: "Lokhttp3/OkHttpClient;", Method: "newCall", Params: "Lokhttp3/Request;", ReturnType: "Lokhttp3/Call;", Line: 77}},
	}}}
	embeddedFile(callbackPath, callback)

	item, ok := bankingFindingsByRule(r)["android.sms.content_collection"]
	if !ok || item.Severity != "high" || item.Kind != finding.KindMalware {
		t.Fatalf("scheduled coroutine SMS upload was not elevated: %+v", item)
	}
	foundCallbackEvidence := false
	for _, evidence := range item.Evidence {
		foundCallbackEvidence = foundCallbackEvidence || strings.Contains(evidence.Snippet, "Coroutine callback constructed and passed")
	}
	if !foundCallbackEvidence {
		t.Fatalf("coroutine dispatch evidence missing from bounded path: %+v", item.Evidence)
	}

	// Package ownership is required for recovered code. A third-party helper
	// inside the same recovered DEX is not part of the SMS upload chain.
	thirdPartyPath := "recovered_code/embedded-dex.dex#code/com/vendor/Network.smali"
	thirdParty := &types.SmaliClass{Name: "com.vendor.Network", Methods: []types.SmaliMethod{{
		Name: "upload", Params: "Ljava/util/List;", ReturnType: "V",
		Invokes: []types.Invoke{{Class: "Lokhttp3/OkHttpClient;", Method: "newCall", Params: "Lokhttp3/Request;", ReturnType: "Lokhttp3/Call;", Line: 78}},
	}}}
	embeddedFile(thirdPartyPath, thirdParty)
	root.Methods[0].Invokes[0].Class = "Lcom/vendor/Network;"
	item, ok = bankingFindingsByRule(r)["android.sms.content_collection"]
	if !ok || item.Severity != "info" || item.Kind != finding.KindInventory {
		t.Fatalf("third-party namespace supplied the SMS network sink: %+v", item)
	}

	// Creating a lambda that is never passed to a coroutine dispatcher must
	// not be treated as a reachable network path.
	root.Methods[0].Invokes[0].Class = "Lcom/example/payload/service/modules/NetworkManager;"
	helper.Methods[0].Invokes = helper.Methods[0].Invokes[:1]
	item, ok = bankingFindingsByRule(r)["android.sms.content_collection"]
	if !ok || item.Severity != "info" || item.Kind != finding.KindInventory {
		t.Fatalf("unscheduled callback was treated as network upload: %+v", item)
	}
}

func TestAndroidBankingFindsContactsQueryWithoutOverclaimingExfiltration(t *testing.T) {
	r := bankingRegressionResult(`<manifest package="com.example.contacts"><application/></manifest>`)
	method := bankingRegressionMethod(r, "smali/app/AddressBookSync.smali", "Lapp/AddressBookSync;", types.Invoke{Class: "Landroid/content/ContentResolver;", Method: "query"})
	method.StringConsts = []types.StringConstant{{Value: "content://com.android.contacts/contacts"}}
	item, ok := bankingFindingsByRule(r)["android.contacts.content_collection"]
	if !ok || item.Severity != "info" || item.Kind != finding.KindInventory || len(item.Evidence) < 2 {
		t.Fatalf("contacts-provider read was missed or overstated: %+v", item)
	}

	negative := bankingRegressionResult(`<manifest package="com.example.contacts"><application/></manifest>`)
	bankingRegressionMethod(negative, "smali/app/AddressBookSync.smali", "Lapp/AddressBookSync;", types.Invoke{Class: "Landroid/content/ContentResolver;", Method: "query"})
	if got, found := bankingFindingsByRule(negative)["android.contacts.content_collection"]; found {
		t.Fatalf("generic provider query without contacts URI became contact access: %+v", got)
	}
}

func TestAndroidBankingFindsTargetedOverlayInjectionAndLockCredentialUpload(t *testing.T) {
	r := bankingRegressionResult(`<manifest package="com.example.test"><application/></manifest>`)
	bankingRegressionMethod(r, "smali/app/AlipayPasswordOverlay.smali", "Lapp/AlipayPasswordOverlay;")
	config := bankingRegressionMethod(r, "smali/app/InjectionConfigManager.smali", "Lapp/InjectionConfigManager;")
	config.StringConsts = []types.StringConstant{{Value: "LOCAL_SERVICE_INJECTION_TARGET", Line: 9}}
	bankingRegressionMethod(r, "smali/app/WebLoader.smali", "Lapp/WebLoader;", types.Invoke{Class: "Landroid/webkit/WebView;", Method: "loadDataWithBaseURL"})
	item, ok := bankingFindingsByRule(r)["android.phishing.targeted_password_overlay_injection"]
	if !ok || item.Severity != "high" || item.Kind != finding.KindMalware || len(item.Evidence) < 3 {
		t.Fatalf("targeted WebView overlay injection not surfaced: %+v", item)
	}

	credential := bankingRegressionResult(`<manifest package="com.example.test"><application/></manifest>`)
	bankingRegressionMethod(credential, "smali/app/PatternCaptureOverlay$saveLockPatternCipherToServer$1.smali", "Lapp/PatternCaptureOverlay$saveLockPatternCipherToServer$1;")
	item, ok = bankingFindingsByRule(credential)["android.credential.device_lock_capture_upload"]
	if !ok || item.Severity != "high" || item.Kind != finding.KindMalware || !strings.Contains(item.Evidence[0].Snippet, "saveLockPatternCipherToServer") {
		t.Fatalf("lock-screen credential upload not surfaced: %+v", item)
	}
	genericCipherUpload := bankingRegressionResult(`<manifest package="com.example.test"><application/></manifest>`)
	bankingRegressionMethod(genericCipherUpload, "smali/app/Upload.smali", "Lapp/Upload;", types.Invoke{Class: "Ljava/io/OutputStream;", Method: "write"})
	bankingRegressionMethod(genericCipherUpload, "smali/app/FileUploader.smali", "Lapp/FileUploader;", types.Invoke{Class: "Lapp/FileUploader;", Method: "uploadCipherToServer"})
	if got, found := bankingFindingsByRule(genericCipherUpload)["android.credential.device_lock_capture_upload"]; found {
		t.Fatalf("generic cipher upload routine became lock credential theft: %+v", got)
	}

	negative := bankingRegressionResult(`<manifest package="com.example.test"><application/></manifest>`)
	bankingRegressionMethod(negative, "smali/app/PasswordOverlay.smali", "Lapp/PasswordOverlay;")
	bankingRegressionMethod(negative, "smali/app/WebLoader.smali", "Lapp/WebLoader;", types.Invoke{Class: "Landroid/webkit/WebView;", Method: "loadDataWithBaseURL"})
	if got, found := bankingFindingsByRule(negative)["android.phishing.targeted_password_overlay_injection"]; found {
		t.Fatalf("generic password overlay and WebView became a targeted injection: %+v", got)
	}
}
