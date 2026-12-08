package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestBankUPICardPhishingRequiresUIAndInterceptionInSameStage(t *testing.T) {
	r := types.NewAnalysisResult("")
	const stage = "recovered_code/payload.dex#code/"
	r.Files[stage+"com/test/UpIPinActivity.smali"] = &types.FileAnalysis{
		Hash: "stage-2", IsAppCode: true,
		SmaliClass: &types.SmaliClass{Name: "Lcom/test/UpIPinActivity;"},
	}
	r.Files[stage+"com/test/SmsReceiver.smali"] = &types.FileAnalysis{
		Hash: "stage-2", IsAppCode: true,
		SmaliClass: &types.SmaliClass{Name: "Lcom/test/SmsReceiver;", Methods: []types.SmaliMethod{{
			Name: "onReceive", Invokes: []types.Invoke{{Class: "Landroid/telephony/SmsMessage;", Method: "getDisplayMessageBody", ReturnType: "Ljava/lang/String;"}},
		}}},
	}
	items := bankUPICardPhishingFindings(r)
	if len(items) != 1 || items[0].RuleID != "bank_upi_card_phishing_ui" || items[0].Kind != finding.KindMalware || items[0].Explanation.Status != "heuristic" {
		t.Fatalf("expected one bounded heuristic finding, got %+v", items)
	}
	delete(r.Files, stage+"com/test/SmsReceiver.smali")
	r.Files["recovered_code/other.dex#code/com/test/SmsReceiver.smali"] = &types.FileAnalysis{
		Hash: "stage-3", IsAppCode: true,
		SmaliClass: &types.SmaliClass{Name: "Lcom/test/SmsReceiver;", Methods: []types.SmaliMethod{{Invokes: []types.Invoke{{Class: "Landroid/telephony/SmsMessage;", Method: "getDisplayMessageBody", ReturnType: "Ljava/lang/String;"}}}}},
	}
	if got := bankUPICardPhishingFindings(r); len(got) != 0 {
		t.Fatalf("cross-stage indicators must not be correlated: %+v", got)
	}
}

func TestBankUPICardPhishingCollapsesSyntheticActivityClasses(t *testing.T) {
	r := types.NewAnalysisResult("")
	const stage = "recovered_code/payload.dex#code/com/test/"
	classes := []string{
		"CardPaymentActivity",
		"CardPaymentActivity$$ExternalSyntheticLambda0",
		"CardPaymentActivity$onCreate$14",
		"UpIPinActivity",
		"UpIPinActivity$Companion",
		"VerifyingUpiPinActivity",
		"WrongUpiPinActivity",
		"CardFailedActivity",
	}
	for _, name := range classes {
		path := stage + name + ".smali"
		r.Files[path] = &types.FileAnalysis{Hash: "stage-2", IsAppCode: true,
			SmaliClass: &types.SmaliClass{Name: "Lcom/test/" + name + ";"}}
	}
	r.Files[stage+"SmsReceiver.smali"] = &types.FileAnalysis{Hash: "stage-2", IsAppCode: true,
		SmaliClass: &types.SmaliClass{Name: "Lcom/test/SmsReceiver;", Methods: []types.SmaliMethod{{
			Invokes: []types.Invoke{{Class: "Landroid/telephony/SmsMessage;", Method: "getDisplayMessageBody", ReturnType: "Ljava/lang/String;"}},
		}}}}

	items := bankUPICardPhishingFindings(r)
	if len(items) != 1 {
		t.Fatalf("expected one finding, got %+v", items)
	}
	item := items[0]
	want := []string{"CardFailedActivity", "CardPaymentActivity", "UpIPinActivity", "VerifyingUpiPinActivity", "WrongUpiPinActivity"}
	if item.Category != string(types.CategoryBankingThreat) {
		t.Fatalf("category = %q, want normalized banking threat category", item.Category)
	}
	var activities []string
	for _, evidence := range item.Evidence {
		if evidence.Type == "activity_class" {
			activities = append(activities, evidence.Snippet)
			if evidence.Location.File != stage+evidence.Snippet+".smali" || evidence.Location.Class != "Lcom/test/"+evidence.Snippet+";" {
				t.Fatalf("activity evidence must point at its base class, got %+v", evidence)
			}
		}
	}
	if len(activities) != len(want) {
		t.Fatalf("synthetic classes leaked into activity evidence: %+v", activities)
	}
	for i, activity := range want {
		if activities[i] != activity {
			t.Fatalf("activity evidence[%d] = %q, want %q", i, activities[i], activity)
		}
	}
}

func TestBankUPICardPhishingEvidenceUsesSourceLocations(t *testing.T) {
	for _, prefix := range []string{"smali/", "recovered_code/payload.dex#code/"} {
		t.Run(prefix, func(t *testing.T) {
			r := types.NewAnalysisResult("")
			const cardClass = "Lcom/test/CardPaymentActivity;"
			const pinClass = "Lcom/test/UpIPinActivity;"
			const smsClass = "Lcom/test/SmsRepository;"
			const notificationClass = "Lcom/test/service/MyNotificationListener;"
			cardPath := prefix + "com/test/CardPaymentActivity.smali"
			pinPath := prefix + "com/test/UpIPinActivity.smali"
			smsPath := prefix + "com/test/SmsRepository.smali"
			notificationPath := prefix + "com/test/service/MyNotificationListener.smali"
			query := types.Invoke{SourceLocation: types.SourceLocation{Line: 73}, Class: "Landroid/content/ContentResolver;", Method: "query", ReturnType: "Landroid/database/Cursor;"}
			notification := types.Invoke{SourceLocation: types.SourceLocation{Line: 29}, Class: "Landroid/service/notification/StatusBarNotification;", Method: "getNotification", ReturnType: "Landroid/app/Notification;"}
			for path, class := range map[string]*types.SmaliClass{
				cardPath: {Name: cardClass},
				pinPath:  {Name: pinClass},
				smsPath: {Name: smsClass, Methods: []types.SmaliMethod{{
					Name: "readInbox", StringConsts: []types.StringConstant{{Value: "content://sms/inbox"}}, Invokes: []types.Invoke{query},
				}}},
				notificationPath: {Name: notificationClass, Methods: []types.SmaliMethod{{Name: "onNotificationPosted", Invokes: []types.Invoke{notification}}}},
			} {
				r.Files[path] = &types.FileAnalysis{Hash: "payload", IsAppCode: true, SmaliClass: class}
			}
			items := bankUPICardPhishingFindings(r)
			if len(items) != 1 {
				t.Fatalf("expected one finding, got %+v", items)
			}
			want := map[string]finding.Location{
				"CardPaymentActivity":        {File: cardPath, Class: cardClass},
				"UpIPinActivity":             {File: pinPath, Class: pinClass},
				query.FullSignature():        {File: smsPath, Class: smsClass, Method: "readInbox", Line: 73},
				notification.FullSignature(): {File: notificationPath, Class: notificationClass, Method: "onNotificationPosted", Line: 29},
				"NotificationListenerService component: " + notificationClass: {File: notificationPath, Class: notificationClass},
			}
			for _, evidence := range items[0].Evidence {
				if evidence.Type != "activity_class" && evidence.Type != "message_interception_api" {
					continue
				}
				location, ok := want[evidence.Snippet]
				if !ok || evidence.Location != location {
					t.Errorf("evidence %q location = %+v, want %+v", evidence.Snippet, evidence.Location, location)
				}
				delete(want, evidence.Snippet)
			}
			if len(want) > 0 {
				t.Fatalf("missing evidence: %+v", want)
			}
		})
	}
}

func TestRecoveredEndpointFindingPrioritizesC2File(t *testing.T) {
	r := types.NewAnalysisResult("")
	const base = "recovered_code/payload.dex#code/com/test/"
	r.Files[base+"ChallanWebActivity.smali"] = &types.FileAnalysis{
		Hash: "stage-2", IsAppCode: true,
		Matches: []types.Match{{Pattern: "https://echallan.parivahan.gov.in/index/accused-challan"}},
		SmaliClass: &types.SmaliClass{Name: "Lcom/test/ChallanWebActivity;", Methods: []types.SmaliMethod{{
			Body: []string{`const-string v0, "https://echallan.parivahan.gov.in/index/accused-challan"`, `invoke-virtual {v1, v0}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V`},
		}}},
	}
	r.Files[base+"FirebaseRepo.smali"] = &types.FileAnalysis{
		Hash: "stage-2", IsAppCode: true,
		Matches: []types.Match{{Pattern: "https://nexus-panel.in/api/"}},
		SmaliClass: &types.SmaliClass{Name: "Lcom/test/FirebaseRepo;", Methods: []types.SmaliMethod{{
			Body: []string{`const-string v0, "https://nexus-panel.in/api/"`, `const-string v2, "X-Signature"`, `invoke-virtual {v1, v0}, Lokhttp3/Request$Builder;->url(Ljava/lang/String;)Lokhttp3/Request$Builder;`},
		}}},
	}
	items := recoveredEndpointFindings(r)
	if len(items) != 1 || items[0].Locations[0].File != base+"FirebaseRepo.smali" {
		t.Fatalf("expected C2 context to anchor IOC finding, got %+v", items)
	}
}
