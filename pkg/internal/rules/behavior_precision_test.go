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
	// The WebView/evaluateJavascript/shouldOverrideUrlLoading trio is the
	// standard advertising-SDK shape; without the login-context fact the
	// phishing rule must stay silent, with it the finding is HIGH.
	noFact := &ConditionContext{Permissions: []string{"android.permission.INTERNET"},
		APICalls: []string{"WebView", "evaluateJavascript", "shouldOverrideUrlLoading"}}
	noFact.Build()
	if _, ok := firedRuleIDs(t, e, noFact)["phishing_webview_login"]; ok {
		t.Fatal("WebView API trio without login context fired phishing_webview_login (AdMob SDK shape)")
	}
	withFact := &ConditionContext{Permissions: []string{"android.permission.INTERNET"},
		APICalls: []string{"WebView", "evaluateJavascript", "shouldOverrideUrlLoading"},
		Facts:    map[string]bool{"webview.login_context": true}}
	withFact.Build()
	if item, ok := firedRuleIDs(t, e, withFact)["phishing_webview_login"]; !ok || item.Severity != "high" {
		t.Fatalf("login-context fact must fire phishing_webview_login HIGH: %+v", item)
	}

	proven := &ConditionContext{Permissions: []string{"android.permission.INTERNET"}, Facts: map[string]bool{"adware.hidden_webview_ad_url": true}}
	proven.Build()
	if item, ok := firedRuleIDs(t, e, proven)["adware_hidden_browser"]; !ok || item.Severity != "medium" {
		t.Fatalf("resolved hidden-WebView fact did not fire: %+v", item)
	}
}
