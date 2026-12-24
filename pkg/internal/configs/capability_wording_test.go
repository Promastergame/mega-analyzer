package configs

import (
	"encoding/json"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/rules"
)

func TestSMSNotificationAndRootReferencesHaveBoundedCapabilityLabels(t *testing.T) {
	e := loadShippedEngine(t)
	ctx := &rules.ConditionContext{
		Permissions: []string{"android.permission.RECEIVE_SMS", "android.permission.SEND_SMS", "android.permission.INTERNET", "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"},
		APICalls:    []string{"SmsManager", "sendTextMessage", "NotificationListenerService", "WebView", "loadDataWithBaseURL", "getInstalledPackages"},
		Strings:     []string{"/system/xbin/su", "/system/bin/su", "test-keys"},
	}
	want := map[string]string{
		"bank_2fa_sms_forward":          "SMS Auto-Forward / Relay Capability",
		"banking_notification_listener": "Notification Listener + Network Capability",
		"evasion_root_detection":        "Root environment inspection references",
		"bank_combo_godfather_pattern":  "WebView content and sensitive-declaration API profile",
	}
	for _, result := range e.EvaluateAll(ctx) {
		title, ok := want[result.RuleID]
		if !ok {
			continue
		}
		if result.RuleName != title || result.FindingKind != "inventory" || result.Score != 0 || result.Severity != "info" || len(result.Limitations) == 0 || len(result.NextChecks) == 0 {
			t.Fatalf("unbounded capability interpretation: %+v", result)
		}
		delete(want, result.RuleID)
	}
	if len(want) > 0 {
		t.Fatalf("capability evidence disappeared: %+v", want)
	}
}

func TestGenericRulesDoNotCarryMalwareFamilyTags(t *testing.T) {
	families := map[string]bool{"godfather": true, "flubot": true, "hook": true, "anubis": true, "cerberus": true, "hydra": true, "sharkbot": true, "vultur": true, "xenomorph": true, "spynote": true, "pegasus": true}
	for _, data := range [][]byte{BankingThreats(), MalwareCombos()} {
		var set rules.RuleSet
		if err := json.Unmarshal(data, &set); err != nil {
			t.Fatal(err)
		}
		for _, rule := range set.Rules {
			if rule.FindingKind != "inventory" {
				continue
			}
			for _, tag := range rule.Tags {
				if families[strings.ToLower(tag)] {
					t.Errorf("generic capability rule %s attributes family tag %q", rule.ID, tag)
				}
			}
		}
	}
}
