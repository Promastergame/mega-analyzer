package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/types"
)

// The WebView+evaluateJavascript+shouldOverrideUrlLoading trio is the
// standard AdMob/Pangle shape. phishing_webview_login must stay silent
// until login-shaped evidence (webview.login_context fact) appears in a
// WebView-touching method: a login URL string or an HTTP-auth callback.
func TestPhishingWebViewLoginRequiresLoginContext(t *testing.T) {
	engine := behaviorRuleEngine(t)
	const baseAPIs = "invoke-virtual {v1, v0, v2}, Landroid/webkit/WebView;->evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V\n" +
		"invoke-virtual {v1, v2}, Landroid/webkit/WebViewClient;->shouldOverrideUrlLoading(Landroid/webkit/WebView;Landroid/webkit/WebResourceRequest;)Z\n"

	admobShape := behaviorFixture(t, baseAPIs)
	if got, found := behaviorResult(evaluateOneFileScoped(engine, admobShape, []string{"android.permission.INTERNET"}), "phishing_webview_login"); found {
		t.Fatalf("ad SDK WebView shape without login context fired phishing: %+v", got)
	}

	loginURL := behaviorFixture(t, "const-string v0, \"https://example.com/login\"\n"+
		"invoke-virtual {v1, v0}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V\n"+baseAPIs)
	got, found := behaviorResult(evaluateOneFileScoped(engine, loginURL, []string{"android.permission.INTERNET"}), "phishing_webview_login")
	if !found {
		t.Fatal("login URL loaded next to WebView JS APIs did not fire phishing_webview_login")
	}
	if got.Severity != "high" {
		t.Fatalf("proven login context must keep HIGH severity: %+v", got)
	}
	if !ruleResultHasFactEvidence(got, webViewLoginContextFact) {
		t.Fatalf("phishing finding lacks the login-context witness: %+v", got.Evidence)
	}

	// AdMob zzj shape: onReceivedHttpAuthRequest overridden only to
	// delegate to super behind a flag - no proceed(), no credentials.
	superDelegateFixture := `.class public Lapp/SdkClient;
.super Landroid/webkit/WebViewClient;
.method public run()V
.locals 3
` + baseAPIs + `return-void
.end method
.method public onReceivedHttpAuthRequest(Landroid/webkit/WebView;Landroid/webkit/HttpAuthHandler;Ljava/lang/String;Ljava/lang/String;)V
.locals 6
invoke-super {v1, v2, v3, v4, v5}, Lapp/BaseClient;->onReceivedHttpAuthRequest(Landroid/webkit/WebView;Landroid/webkit/HttpAuthHandler;Ljava/lang/String;Ljava/lang/String;)V
return-void
.end method
`
	sdkFA := &types.FileAnalysis{Path: "smali/app/SdkClient.smali", IsAppCode: true, SmaliClass: parseCryptoFixture(t, superDelegateFixture)}
	if got, found := behaviorResult(evaluateOneFileScoped(engine, sdkFA, []string{"android.permission.INTERNET"}), "phishing_webview_login"); found {
		t.Fatalf("super-delegating onReceivedHttpAuthRequest (AdMob zzj shape) fired phishing: %+v", got)
	}

	authFixture := `.class public Lapp/LoginClient;
.super Landroid/webkit/WebViewClient;
.method public run()V
.locals 3
` + baseAPIs + `return-void
.end method
.method public onReceivedHttpAuthRequest(Landroid/webkit/WebView;Landroid/webkit/HttpAuthHandler;Ljava/lang/String;Ljava/lang/String;)V
.locals 2
invoke-virtual {p2, p3}, Landroid/webkit/HttpAuthHandler;->proceed(Ljava/lang/String;Ljava/lang/String;)V
return-void
.end method
`
	fa := &types.FileAnalysis{Path: "smali/app/LoginClient.smali", IsAppCode: true, SmaliClass: parseCryptoFixture(t, authFixture)}
	if got, found := behaviorResult(evaluateOneFileScoped(engine, fa, []string{"android.permission.INTERNET"}), "phishing_webview_login"); !found {
		t.Fatalf("HTTP-auth callback in the WebViewClient class did not establish login context: %+v", got)
	}
}

// Library-only capability co-presence (no concrete witness) must not hold
// the Malware score: data_exfil_file_theft without a linked
// file-to-network flow and insecure_broadcast in bundled SDK code demote
// to inventory, while a proven linked flow in a library stays actionable
// (capped/downgraded, not erased).
func TestLibraryOnlyComboCoPresenceIsInventory(t *testing.T) {
	const header = ".class public Lfixture/Example;\n.super Ljava/lang/Object;\n.method public run()V\n.locals 12\n"
	const footer = "\nreturn-void\n.end method"

	cases := []struct {
		name, rule, path, body string
		perms                  []string
		wantInventory          bool
	}{
		{
			name: "data_exfil_coPresenceLibrary", rule: "data_exfil_file_theft",
			path: "smali/com/google/android/gms/internal/ads/zzcdq.smali",
			body: "invoke-virtual {v9}, Ljava/io/File;->listFiles()[Ljava/io/File;\n" +
				"invoke-virtual {v8}, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;\n",
			perms:         []string{"android.permission.INTERNET", "android.permission.READ_EXTERNAL_STORAGE"},
			wantInventory: true,
		},
		{
			name: "data_exfil_linkedProofLibrary", rule: "data_exfil_file_theft",
			path: "smali/com/google/android/gms/internal/ads/zzcdq.smali",
			body: "invoke-virtual {v9}, Ljava/io/File;->listFiles()[Ljava/io/File;\n" +
				"invoke-virtual {v8}, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;\n" +
				"move-result-object v3\n" +
				"invoke-virtual {v0, v1}, Ljava/io/FileInputStream;->read([B)I\n" +
				"move-result v2\n" +
				"invoke-virtual {v3, v1}, Ljava/io/OutputStream;->write([B)V\n",
			perms:         []string{"android.permission.INTERNET", "android.permission.READ_EXTERNAL_STORAGE"},
			wantInventory: false,
		},
		{
			name: "insecureBroadcastLibrary", rule: "insecure_broadcast",
			path: "smali/com/bytedance/sdk/openadsdk/core/settings/woP.smali",
			body: "const-string v0, \"token\"\n" +
				"invoke-virtual {v1, v0}, Landroid/content/Context;->sendBroadcast(Landroid/content/Intent;)V\n",
			perms:         []string{"android.permission.INTERNET"},
			wantInventory: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &Pipeline{rulesEngine: loadRulesEngine(), result: types.NewAnalysisResult("")}
			file := bankingDispatchFixture(t, p.result, tc.path, header+tc.body+footer)
			file.IsLibrary, file.IsAppCode = true, false
			var (
				found     bool
				sev, kind string
				score     int
			)
			for _, item := range p.evaluateFileScopedCombos(tc.perms) {
				if item.RuleID == tc.rule {
					found, sev, score, kind = true, item.Severity, item.Score, item.FindingKind
				}
			}
			if !found {
				t.Fatalf("%s did not fire at all", tc.rule)
			}
			if tc.wantInventory {
				if sev != "info" || score != 0 || kind != "inventory" {
					t.Fatalf("library-only co-presence must demote to inventory, got sev=%q score=%d kind=%q", sev, score, kind)
				}
			} else if sev != "medium" || score != 60 || kind == "inventory" {
				t.Fatalf("proven library flow must stay actionable (medium/60 cap), got sev=%q score=%d kind=%q", sev, score, kind)
			}
		})
	}
}
