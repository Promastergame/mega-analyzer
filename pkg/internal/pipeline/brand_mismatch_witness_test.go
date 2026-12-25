package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestGovernmentPaymentImpersonationUsesActivityWitnesses(t *testing.T) {
	r := bankingRegressionResult(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.veltrix.documents"><application android:label="mParivahan"/></manifest>`)
	bankingRegressionMethod(r, "Sms.smali", "Lcom/veltrix/documents/Sms;", types.Invoke{Class: "Landroid/telephony/SmsMessage;", Method: "getDisplayMessageBody"})
	const prefix = "smali/com/veltrix/documents/"
	for _, activity := range []string{"UpIPinActivity", "CardPaymentActivity"} {
		for _, suffix := range []string{"", "$$ExternalSyntheticLambda0"} {
			name := activity + suffix
			bankingDispatchFixture(t, r, prefix+name+".smali", ".class public Lcom/veltrix/documents/"+name+";\n.super Ljava/lang/Object;")
		}
	}
	bankingDispatchFixture(t, r, prefix+"ChallanWebActivity.smali", `.class public Lcom/veltrix/documents/ChallanWebActivity;
.super Ljava/lang/Object;
.field private static final CHALLAN_URL:Ljava/lang/String; = "https://echallan.parivahan.gov.in/"`)
	const rule = "android.masquerading.known_package_brand_mismatch"
	item, found := bankingFindingsByRule(r)[rule]
	if !found {
		t.Fatal("government payment impersonation finding missing")
	}
	for _, tc := range []struct{ label, activity string }{
		{"UPI PIN screen: ", "UpIPinActivity"},
		{"Card payment screen: ", "CardPaymentActivity"},
	} {
		matched := false
		for _, evidence := range item.Evidence {
			if !strings.HasPrefix(evidence.Snippet, tc.label) {
				continue
			}
			matched = true
			class := r.Files[prefix+tc.activity+".smali"].SmaliClass.Name
			if evidence.Snippet != tc.label+class || evidence.Location.Class != class || evidence.Location.File != prefix+tc.activity+".smali" {
				t.Fatalf("screen witness selected an activity helper: %+v", evidence)
			}
		}
		if !matched {
			t.Fatalf("%s witness missing: %+v", tc.activity, item.Evidence)
		}
	}
	for _, activity := range []string{"UpIPinActivity", "CardPaymentActivity"} {
		t.Run("helper_without_"+activity, func(t *testing.T) {
			path := prefix + activity + ".smali"
			file := r.Files[path]
			delete(r.Files, path)
			defer func() { r.Files[path] = file }()
			if item, found := bankingFindingsByRule(r)[rule]; found {
				t.Fatalf("activity helper alone established a payment screen: %+v", item.Evidence)
			}
		})
	}
}
