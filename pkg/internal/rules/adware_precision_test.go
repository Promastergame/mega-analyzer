package rules

import "testing"

func TestShippedAdwareCoPresenceIsInventory(t *testing.T) {
	engine := loadShippedRuleSets(t)
	context := &ConditionContext{
		Permissions: []string{"android.permission.SYSTEM_ALERT_WINDOW", "android.permission.RECEIVE_BOOT_COMPLETED"},
		APICalls:    []string{"WebView", "loadUrl"},
		Strings:     []string{"doubleclick.net", "googlesyndication.com"},
	}
	context.Build()
	result, found := firedRuleIDs(t, engine, context)["adware_aggressive"]
	if !found || result.Severity != "info" || result.Score != 0 || result.FindingKind != "inventory" {
		t.Fatalf("API/domain co-presence established aggressive adware without a resolved URL flow: %+v", result)
	}
}
