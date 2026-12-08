package rules

import "testing"

func TestShippedBehaviorRulesRequireConcreteProofForHighClaims(t *testing.T) {
	e := loadShippedRuleSets(t)
	ctx := &ConditionContext{Permissions: []string{"android.permission.INTERNET", "android.permission.READ_EXTERNAL_STORAGE"},
		APICalls: []string{"WebView", "setVisibility", "loadUrl", "listFiles", "HttpURLConnection"},
		Strings:  []string{"doubleclick.net", "googlesyndication", "applovin", "unityads", "inmobi"}}
	ctx.Build()
	got := firedRuleIDs(t, e, ctx)
	if item, ok := got["data_exfil_file_theft"]; !ok || item.Severity != "medium" {
		t.Fatalf("unlinked file/network APIs must remain MEDIUM: %+v", item)
	}
	if item, ok := got["adware_hidden_browser"]; ok {
		t.Fatalf("API/string co-presence cannot prove a hidden WebView: %+v", item)
	}
	proven := &ConditionContext{Permissions: []string{"android.permission.INTERNET"}, Facts: map[string]bool{"adware.hidden_webview_ad_url": true}}
	proven.Build()
	if item, ok := firedRuleIDs(t, e, proven)["adware_hidden_browser"]; !ok || item.Severity != "medium" {
		t.Fatalf("resolved hidden-WebView fact did not fire: %+v", item)
	}
}
