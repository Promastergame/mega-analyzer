package pipeline

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

func bankingDispatchFixture(t *testing.T, r *types.AnalysisResult, path, body string) *types.FileAnalysis {
	t.Helper()
	file := &types.FileAnalysis{Path: path, IsAppCode: true, SmaliClass: parseCryptoFixture(t, body)}
	r.Files[path] = file
	return file
}

const bankingDispatchRead = `.class public Lapp/SmsSyncer;
.super Ljava/lang/Object;
.method public readSince()V
 .locals 2
 const-string v0, "content://mms"
 invoke-virtual {v0,v1}, Landroid/content/ContentResolver;->query(Landroid/net/Uri;)Landroid/database/Cursor;
 return-void
.end method`

const bankingDispatchSync = `.class public Lapp/FirebaseRepo;
.super Ljava/lang/Object;
.method public oneShotSmsSyncSince()V
 .locals 1
 invoke-virtual {v0}, Lapp/SmsSyncer;->readSince()V
 invoke-virtual {v0}, Lapp/Network;->upload()V
 return-void
.end method`

const bankingDispatchNetwork = `.class public Lapp/Network;
.super Ljava/lang/Object;
.method public upload()V
 .locals 1
 invoke-interface {v0}, Lokhttp3/Call;->execute()Lokhttp3/Response;
 return-void
.end method`

const bankingDispatchFCM = `.class public Lapp/Messaging;
.super Lcom/google/firebase/messaging/FirebaseMessagingService;
.method public onMessageReceived(Lcom/google/firebase/messaging/RemoteMessage;)V
 .locals 2
 invoke-virtual {p1}, Lcom/google/firebase/messaging/RemoteMessage;->getData()Ljava/util/Map;
 move-result-object v0
 invoke-virtual {v0}, Lapp/FirebaseRepo;->oneShotSmsSyncSince()V
 invoke-virtual {v0,v1}, Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;)V
 return-void
.end method`

func dispatchRegressionResult(t *testing.T) *types.AnalysisResult {
	r := bankingRegressionResult(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application><activity android:name="app.Main"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.INFO"/></intent-filter></activity><receiver android:name="app.Boot"><intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter></receiver></application></manifest>`)
	bankingDispatchFixture(t, r, "Read.smali", bankingDispatchRead)
	bankingDispatchFixture(t, r, "Sync.smali", bankingDispatchSync)
	bankingDispatchFixture(t, r, "Network.smali", bankingDispatchNetwork)
	return r
}

func TestSMSCollectionFollowsDelegatedSyncAndRequiresConnectedProvider(t *testing.T) {
	r := dispatchRegressionResult(t)
	item := bankingFindingsByRule(r)["android.sms.content_collection"]
	if item.Severity != "high" || item.Kind != finding.KindMalware || len(item.Evidence) < 4 {
		t.Fatalf("delegated SMS/MMS read/upload missed: %+v", item)
	}
	if _, ok := bankingFindingsByRule(r)["android.evasion.hidden_launcher_sensitive_background"]; !ok {
		t.Fatal("real missing launcher with boot + SMS upload was lost")
	}
	// A same-named overload that is never called cannot donate a network path.
	r.Files["Sync.smali"].SmaliClass.Methods[0].Invokes[1].Params = "I"
	item = bankingFindingsByRule(r)["android.sms.content_collection"]
	if item.Severity != "info" {
		t.Fatalf("unresolved helper supplied network path: %+v", item)
	}
	r = dispatchRegressionResult(t)
	r.Files["Read.smali"].SmaliClass.Methods[0].Name = "unconnected"
	item = bankingFindingsByRule(r)["android.sms.content_collection"]
	if item.Severity != "info" {
		t.Fatalf("unconnected provider query upgraded sync name: %+v", item)
	}
}

func TestFCMControlPromotionRequiresConnectedSensitiveDispatch(t *testing.T) {
	r := dispatchRegressionResult(t)
	bankingDispatchFixture(t, r, "Messaging.smali", bankingDispatchFCM)
	base := []rules.RuleEvaluationResult{{RuleID: "bank_c2_firebase", Severity: "info"}, {RuleID: "c2_websocket", Severity: "info"}}
	got := promoteDispatchedC2Rules(base, r)
	if got[0].Severity != "high" || len(got[0].Evidence) < 6 {
		t.Fatalf("FCM sensitive control path not promoted: %+v", got[0])
	}
	if got[1].Severity != "info" {
		t.Fatalf("disconnected websocket inherited FCM behavior: %+v", got[1])
	}
	r.Files["Messaging.smali"].SmaliClass.Methods[0].Invokes[2].Method = "getDefault"
	got = promoteDispatchedC2Rules([]rules.RuleEvaluationResult{{RuleID: "bank_c2_firebase", Severity: "info"}}, r)
	if got[0].Severity != "info" {
		t.Fatalf("FCM/SMS collection without command action became C2: %+v", got)
	}
}

func TestWebSocketPromotionRequiresRegisteredListenerAndItsOwnCommandPath(t *testing.T) {
	r := dispatchRegressionResult(t)
	bankingDispatchFixture(t, r, "Listener.smali", `.class public Lapp/Listener;
.super Lokhttp3/WebSocketListener;
.method public onMessage(Lokhttp3/WebSocket;Ljava/lang/String;)V
 .locals 2
 invoke-virtual {v0,v1}, Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;)V
 invoke-virtual {v0}, Lapp/Network;->upload()V
 return-void
.end method`)
	bankingDispatchFixture(t, r, "Socket.smali", `.class public Lapp/Socket;
.super Ljava/lang/Object;
.method public connect()V
 .locals 3
 new-instance v0, Lapp/Listener;
 invoke-direct {v0}, Lapp/Listener;-><init>()V
 invoke-virtual {v1,v2,v0}, Lokhttp3/OkHttpClient;->newWebSocket(Lokhttp3/Request;Lokhttp3/WebSocketListener;)Lokhttp3/WebSocket;
 return-void
.end method`)
	for _, registered := range []bool{true, false} {
		if !registered {
			r.Files["Socket.smali"].SmaliClass.Methods[0].Invokes[1].Registers[2] = "v2"
		}
		got := promoteDispatchedC2Rules([]rules.RuleEvaluationResult{{RuleID: "c2_websocket", Severity: "info"}}, r)
		if (got[0].Severity == "high") != registered {
			t.Fatalf("registered=%v finding=%+v", registered, got)
		}
	}
}

func TestSDKDelayedExecutionIsInformationalAndUSSDRulesSupersede(t *testing.T) {
	p := &Pipeline{rulesEngine: loadRulesEngine(), result: types.NewAnalysisResult("")}
	file := bankingDispatchFixture(t, p.result, "smali/androidx/core/app/AlarmManagerCompat.smali", `.class public Landroidx/core/app/AlarmManagerCompat;
.super Ljava/lang/Object;
.method public delay()V
 .locals 1
 invoke-virtual {v0}, Landroid/app/AlarmManager;->setExactAndAllowWhileIdle()V
 return-void
.end method`)
	file.IsLibrary = true
	found := false
	for _, item := range p.evaluateFileScopedCombos([]string{"android.permission.RECEIVE_BOOT_COMPLETED"}) {
		found = found || item.RuleID == "evasion_delayed_execution"
		if item.RuleID == "evasion_delayed_execution" && (item.Severity != "info" || item.Score != 0) {
			t.Fatalf("SDK scheduling remains evasion: %+v", item)
		}
	}
	if !found {
		t.Fatal("SDK scheduling fixture did not exercise delayed-execution rule")
	}
	e := triageBankingEngine(t)
	source := rules.EvidenceSource{File: "CallForwardingHelper.smali", Line: 2059, Snippet: "linked forwarding activation and USSD sink"}
	ctx := newSourceRuleContext()
	for _, perm := range []string{"CALL_PHONE", "READ_PHONE_STATE", "READ_SMS"} {
		addRuleSource(ctx, "permission", "android.permission."+perm, rules.EvidenceSource{File: "AndroidManifest.xml"})
	}
	addRuleSource(ctx, "fact", linkedUSSDForwardingFact, source)
	items := e.ApplySupersedes(e.EvaluateGlobalRules(ctx))
	counts := map[string]int{}
	for _, item := range items {
		counts[item.RuleID]++
	}
	if counts["bank_ussd_call_forwarding"] != 1 || counts["bank_call_forward_ussd"] != 0 {
		t.Fatalf("duplicate USSD finding: %+v", counts)
	}
}

func TestGovernmentPaymentImpersonationRequiresExactOfficialPortalWitness(t *testing.T) {
	for _, source := range []string{"method", "field"} {
		for _, tc := range []struct {
			name, portal string
			want         bool
		}{
			{"host_only", "https://echallan.parivahan.gov.in", true},
			{"full_path", "https://echallan.parivahan.gov.in/index/accused-challan", true},
			{"host_case", "https://ECHALLAN.PARIVAHAN.GOV.IN/", true},
			{"host_suffix", "https://echallan.parivahan.gov.in.evil.example/", false},
			{"host_prefix", "https://fake-echallan.parivahan.gov.in/", false},
			{"query_lure", "https://evil.example/?portal=https://echallan.parivahan.gov.in/", false},
			{"userinfo_lure", "https://echallan.parivahan.gov.in@evil.example/", false},
			{"http", "http://echallan.parivahan.gov.in/", false},
		} {
			t.Run(source+"/"+tc.name, func(t *testing.T) {
				r := bankingRegressionResult(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.veltrix.documents"><application android:label="mParivahan"/></manifest>`)
				bankingRegressionMethod(r, "Sms.smali", "Lcom/veltrix/documents/Sms;", types.Invoke{Class: "Landroid/telephony/SmsMessage;", Method: "getDisplayMessageBody"})
				for _, name := range []string{"UpIPinActivity", "CardPaymentActivity"} {
					bankingDispatchFixture(t, r, name+".smali", ".class public Lcom/veltrix/documents/"+name+";\n.super Ljava/lang/Object;")
				}
				body := ".class public Lcom/veltrix/documents/ChallanWebActivity;\n.super Ljava/lang/Object;\n"
				if source == "field" {
					body += ".field private static final CHALLAN_URL:Ljava/lang/String; = " + strconv.Quote(tc.portal)
				} else {
					body += ".method public onCreate()V\n .locals 1\n const-string v0, " + strconv.Quote(tc.portal) + "\n return-void\n.end method"
				}
				bankingDispatchFixture(t, r, "ChallanWebActivity.smali", body)
				item, found := bankingFindingsByRule(r)["android.masquerading.known_package_brand_mismatch"]
				if found != tc.want {
					t.Fatalf("portal witness want=%v got=%+v", tc.want, item)
				}
				if !found {
					return
				}
				for _, evidence := range item.Evidence {
					if evidence.Snippet == tc.portal && evidence.Location.File == "ChallanWebActivity.smali" && evidence.Location.Line > 0 {
						return
					}
				}
				t.Fatalf("exact portal source location missing: %+v", item.Evidence)
			})
		}
	}
}

func TestLocalVeltrixBankingPaths(t *testing.T) {
	dir := os.Getenv("MEGA_VELTRIX_SMALI")
	if dir == "" {
		t.Skip("optional local static smali corpus")
	}
	manifest, err := os.ReadFile(filepath.Join(dir, "AndroidManifest.xml"))
	if err != nil {
		t.Fatal(err)
	}
	r := bankingRegressionResult(string(manifest))
	resourceTable, err := axml.ParseARSCFile(filepath.Join(dir, "resources.arsc"))
	if err != nil {
		t.Fatal(err)
	}
	decodedManifest := retainedAPKManifest(r)
	if decodedManifest == nil {
		t.Fatal("sample manifest could not be decoded")
	}
	axml.ResolveManifest(decodedManifest, resourceTable)
	manifest = decodedManifest.XMLBytes
	r.Files["AndroidManifest.xml"].XMLData.ManifestSource = string(manifest)
	manifestCtx := createDetectorCtx("AndroidManifest.xml", manifest, types.FileTypeXML)
	manifestCtx.Job.Path = filepath.Join(dir, "AndroidManifest.xml")
	NewManifestInfoDetector().Detect(manifestCtx, r.Files["AndroidManifest.xml"])
	for _, match := range r.Files["AndroidManifest.xml"].Matches {
		if match.Context == "Application label" {
			t.Logf("resolved application label: %q", match.Pattern)
		}
	}
	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".smali") {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		bankingDispatchFixture(t, r, filepath.ToSlash(rel), string(content))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(nativePaymentSecretSubmissionFindings(r)) == 0 {
		t.Fatal("native payment secret body binding missed")
	}
	if item := bankingFindingsByRule(r)["android.masquerading.known_package_brand_mismatch"]; item.Severity != "high" {
		t.Fatalf("government-service payment impersonation missed: %+v", item)
	}
	if item := bankingFindingsByRule(r)["android.sms.content_collection"]; item.Severity != "high" {
		t.Fatalf("sample delegated SMS synchronization remained %s", item.Severity)
	}
	if witnesses := dispatchedSensitiveC2Witnesses(r); len(witnesses) == 0 {
		t.Fatal("FCM sensitive dispatch missed")
	}
	if len(remoteSensitiveDispatchWitnesses(r, "websocket")) == 0 {
		t.Fatal("registered websocket command dispatch missed")
	}
	if items := bankUPICardPhishingFindings(r); len(items) != 1 {
		t.Fatalf("outer APK payment/interception profile missed: %+v", items)
	}
}
