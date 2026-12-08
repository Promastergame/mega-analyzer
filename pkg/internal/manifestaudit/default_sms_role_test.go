package manifestaudit

import (
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader/axml"
)

func TestDefaultSMSRolePrivateAPKRegression(t *testing.T) {
	path := os.Getenv("MEGA_ANALYZER_SMS_ROLE_APK")
	if path == "" {
		t.Skip("set MEGA_ANALYZER_SMS_ROLE_APK to a private APK declaring the complete SMS role")
	}
	m, err := LoadManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range append(append(append([]axml.Component(nil), m.Activities...), m.Receivers...), m.Services...) {
		for _, f := range c.IntentFilts {
			if smsFilterAction(f, "android.intent.action.SENDTO") || smsFilterAction(f, "android.provider.Telephony.SMS_DELIVER") || smsFilterAction(f, "android.provider.Telephony.WAP_PUSH_DELIVER") || smsFilterAction(f, "android.intent.action.RESPOND_VIA_MESSAGE") {
				t.Logf("SMS role candidate %s: disabled=%v permission=%s schemes=%v", c.Name, c.Enabled != nil && !*c.Enabled, c.Permission, f.DataScheme)
			}
		}
	}
	if DetectDefaultSMSAppRole(m) == nil {
		for _, components := range [][]axml.Component{m.Activities, m.Receivers, m.Services} {
			for _, c := range components {
				for _, f := range c.IntentFilts {
					if smsFilterAction(f, "android.intent.action.SENDTO") || smsFilterAction(f, "android.provider.Telephony.SMS_DELIVER") || smsFilterAction(f, "android.provider.Telephony.WAP_PUSH_DELIVER") || smsFilterAction(f, "android.intent.action.RESPOND_VIA_MESSAGE") {
						if c.Exported != nil {
							t.Logf("exported=%v", *c.Exported)
						}
						if c.Enabled != nil {
							t.Logf("enabled=%v", *c.Enabled)
						}
						t.Logf("SMS role candidate: %+v", c)
					}
				}
			}
		}
		t.Fatal("private APK lost its complete SMS role contract")
	}
	issue := hasIssue(Audit("private.apk", m), "manifest.default_sms_app_role")
	if issue == nil || issue.Severity != SevInfo || issue.Score != 0 {
		t.Fatalf("private APK role was not preserved as inventory: %+v", issue)
	}
}

func smsRoleFixture() *axml.Manifest {
	return &axml.Manifest{Package: "example.messaging", MinSDK: 23, TargetSDK: 34,
		Activities: []axml.Component{{Name: ".ComposeActivity", Exported: boolPtr(true), IntentFilts: []axml.IntentFilter{{Actions: []string{"android.intent.action.SENDTO"}, DataScheme: []string{"sms", "smsto", "mms", "mmsto"}}}}},
		Receivers: []axml.Component{
			{Name: ".SmsReceiver", Exported: boolPtr(true), Permission: "android.permission.BROADCAST_SMS", IntentFilts: []axml.IntentFilter{{Actions: []string{"android.provider.Telephony.SMS_DELIVER"}}}},
			{Name: ".MmsReceiver", Exported: boolPtr(true), Permission: "android.permission.BROADCAST_WAP_PUSH", IntentFilts: []axml.IntentFilter{{Actions: []string{"android.provider.Telephony.WAP_PUSH_DELIVER"}}}},
		},
		Services: []axml.Component{{Name: ".RespondService", Exported: boolPtr(true), Permission: "android.permission.SEND_RESPOND_VIA_MESSAGE", IntentFilts: []axml.IntentFilter{{Actions: []string{"android.intent.action.RESPOND_VIA_MESSAGE"}}}}},
	}
}

func TestDefaultSMSRoleCompleteContractIsCapability(t *testing.T) {
	m := smsRoleFixture()
	r := Audit("messenger.apk", m)
	issue := hasIssue(r, "manifest.default_sms_app_role")
	if issue == nil || issue.Severity != SevInfo || issue.Score != 0 {
		t.Fatalf("complete role must be an informational capability: %+v", issue)
	}
	for _, evidence := range []string{".ComposeActivity", ".SmsReceiver", ".MmsReceiver", ".RespondService", "sms, smsto, mms, mmsto", "ROLE_SMS was granted"} {
		if !strings.Contains(issue.Payload+issue.Description, evidence) {
			t.Errorf("missing role evidence or limitation %q", evidence)
		}
	}
	m.Activities[0].Name = ".LerokageyiActivity_a806"
	issue = hasIssue(Audit("sample.apk", m), "manifest.default_sms_app_role")
	if issue == nil || !strings.Contains(issue.Description, "Generated component name(s): .LerokageyiActivity_a806") || issue.Score != 0 {
		t.Fatalf("generated name context lost or became malware proof: %+v", issue)
	}
}

func TestDefaultSMSRoleRejectsIncompleteOrInoperativeContract(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*axml.Manifest)
	}{
		{"missing activity", func(m *axml.Manifest) { m.Activities = nil }},
		{"missing SMS receiver", func(m *axml.Manifest) { m.Receivers = m.Receivers[1:] }},
		{"missing MMS receiver", func(m *axml.Manifest) { m.Receivers = m.Receivers[:1] }},
		{"missing service", func(m *axml.Manifest) { m.Services = nil }},
		{"SMS permission wrong", func(m *axml.Manifest) { m.Receivers[0].Permission = "android.permission.RECEIVE_SMS" }},
		{"MMS permission missing", func(m *axml.Manifest) { m.Receivers[1].Permission = "" }},
		{"service permission wrong", func(m *axml.Manifest) { m.Services[0].Permission = "android.permission.SEND_SMS" }},
		{"SMS_RECEIVED is not SMS_DELIVER", func(m *axml.Manifest) {
			m.Receivers[0].IntentFilts[0].Actions[0] = "android.provider.Telephony.SMS_RECEIVED"
		}},
		{"missing scheme", func(m *axml.Manifest) { m.Activities[0].IntentFilts[0].DataScheme = []string{"sms", "smsto", "mms"} }},
		{"schemes on unrelated filter", func(m *axml.Manifest) {
			m.Activities[0].IntentFilts = []axml.IntentFilter{{Actions: []string{"android.intent.action.SENDTO"}}, {Actions: []string{"android.intent.action.VIEW"}, DataScheme: []string{"sms", "smsto", "mms", "mmsto"}}}
		}},
		{"schemes across different activities", func(m *axml.Manifest) {
			c := m.Activities[0]
			c.Name = ".OtherActivity"
			c.IntentFilts = []axml.IntentFilter{{Actions: []string{"android.intent.action.SENDTO"}, DataScheme: []string{"mms", "mmsto"}}}
			m.Activities[0].IntentFilts[0].DataScheme = []string{"sms", "smsto"}
			m.Activities = append(m.Activities, c)
		}},
		{"receiver not exported", func(m *axml.Manifest) { m.Receivers[0].Exported = boolPtr(false) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := smsRoleFixture()
			tc.mutate(m)
			if got := DetectDefaultSMSAppRole(m); got != nil {
				t.Fatalf("incomplete role accepted: %+v", got)
			}
		})
	}
}

func TestDefaultSMSRoleDisabledContractRetainsDeclaredCapability(t *testing.T) {
	m := smsRoleFixture()
	for _, components := range [][]axml.Component{m.Activities, m.Receivers, m.Services} {
		for i := range components {
			components[i].Enabled = boolPtr(false)
		}
	}
	role := DetectDefaultSMSAppRole(m)
	if role == nil || role.EnabledContract || len(role.DisabledComponents) != 4 {
		t.Fatalf("disabled role contract disappeared or became currently enabled: %+v", role)
	}
	issue := hasIssue(Audit("sample.apk", m), "manifest.default_sms_app_role")
	if issue == nil || issue.Severity != SevInfo || issue.Score != 0 || !strings.Contains(issue.Title, "disabled components") || !strings.Contains(issue.Description, "current role eligibility is not established") || !strings.Contains(issue.Payload, "Declared android:enabled=false:") {
		t.Fatalf("disabled state/limitation lost in issue: %+v", issue)
	}
	m.Receivers[1].Permission = "unrelated.PERMISSION"
	if DetectDefaultSMSAppRole(m) != nil {
		t.Fatal("disabled components must still satisfy the full permission contract")
	}
}

func TestDefaultSMSRoleEnabledAlternativeCompletesContract(t *testing.T) {
	m := smsRoleFixture()
	m.Activities[0].Enabled = boolPtr(false)
	enabled := m.Activities[0]
	enabled.Name, enabled.Enabled = ".EnabledCompose", nil
	m.Activities = append(m.Activities, enabled)
	role := DetectDefaultSMSAppRole(m)
	if role == nil || !role.EnabledContract || len(role.DisabledComponents) != 1 {
		t.Fatalf("disabled alternative hid the complete enabled contract: %+v", role)
	}
	if issue := role.issue(); strings.Contains(issue.Description, "current role eligibility is not established") || !strings.Contains(issue.Description, ".ComposeActivity") {
		t.Fatalf("incorrect alternative component state: %+v", issue)
	}
}

func TestDefaultSMSRoleSchemesCanUseSeparateSENDTOFilters(t *testing.T) {
	m := smsRoleFixture()
	m.Activities[0].IntentFilts = nil
	for _, scheme := range []string{"sms", "smsto", "mms", "mmsto"} {
		m.Activities[0].IntentFilts = append(m.Activities[0].IntentFilts, axml.IntentFilter{Actions: []string{"android.intent.action.SENDTO"}, DataScheme: []string{scheme}})
	}
	if DetectDefaultSMSAppRole(m) == nil {
		t.Fatal("one activity with four SENDTO filters must complete the contract")
	}
}
