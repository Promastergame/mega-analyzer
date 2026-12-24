package rules

import (
	"testing"

	"mega-analyzer/pkg/internal/configs"
)

// Differential check: every condition of every shipped rule must evaluate
// identically through the AC prefilter (ctx.matched set) and the legacy
// per-condition scan (ctx.matched == nil → containsCondition fallback).
func TestACDifferential(t *testing.T) {
	e := NewEngine()
	for _, name := range []string{"banking_threats.json", "malware_combos.json", "permission_rules.json", "context_downgrades.json"} {
		data, ok := configs.File(name)
		if !ok {
			continue
		}
		if err := e.LoadRulesFromBytes(name, data); err != nil {
			t.Fatal(err)
		}
	}

	contexts := []*ConditionContext{
		{
			Permissions: []string{"android.permission.INTERNET", "android.permission.RECEIVE_BOOT_COMPLETED", "android.permission.WAKE_LOCK", "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.CALL_PHONE", "android.permission.RECEIVE_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"},
			APICalls:    []string{"Runtime.getRuntime", "exec", "ClassLoader", "loadClass", "getMethod", "WebView", "loadUrl", "CookieManager", "getCookie", "Ljava/net/Socket;", "DexClassLoader", "defineClass", "sendUssdRequest", "dispatchGesture", "performAction", "addJavascriptInterface", "evaluateJavascript", "TelecomManager.endCall", "MediaPlayer"},
			Strings:     []string{"mining", "stratum", "hashrate", "monero", "doubleclick.net", "googlesyndication", "applovin", "inmobi", "unityads", "**21*attacker_number#", "usually", "secret_key", "getInputStream", "openConnection"},
			Classes:     []string{"Lcom/example/Shell;", "Landroid/webkit/WebView;", "Lfoo/bar/Baz;"},
			Methods:     []string{"exec", "loadUrl", "onCreate"},
			Facts:       map[string]bool{"linked.ussd_call_forwarding": true, "payload.encrypted_stage_container": true, "manifest.accessibility_service": true},
		},
		{
			Permissions: []string{"android.permission.INTERNET"},
			APICalls:    []string{"usually", "FileInputStream", "TrustedSocketFactory", "DefaultTrustedSocketFactory", "SecureX509TrustManager"},
			Strings:     []string{"su", "http://www.example.com", "secret"},
		},
		{},
	}

	checked := 0
	for ci, ctx := range contexts {
		ctx.Build()
		e.prepareMatches(ctx)
		legacy := *ctx
		legacy.matched = nil

		for cat, set := range e.rules {
			for _, rule := range set {
				for _, cond := range rule.Conditions {
					got := e.evalConditionInner(cond, ctx)
					want := e.evalConditionInner(cond, &legacy)
					if got != want {
						t.Errorf("ctx %d rule %s cond %+v: AC=%v legacy=%v", ci, rule.ID, cond, got, want)
					}
					checked++
				}
				_ = cat
			}
		}
	}
	t.Logf("checked %d condition evaluations", checked)
}
