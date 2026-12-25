package pipeline

import (
	"fmt"
	"strings"

	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

const webViewLoginContextFact = "webview.login_context"

// WebView + evaluateJavascript + shouldOverrideUrlLoading is the standard
// shape of every advertising WebView (AdMob signal generation, Pangle,
// AppLovin, Unity Ads), so co-presence alone cannot establish a phishing
// login form. Require login-shaped evidence tied to WebView use in the
// SAME method: an HTTP-auth callback, a login-named method driving a
// WebView, or a login/auth URL or credential-form string next to a WebView
// call. Ad SDK signal-collection JS carries none of these markers.
func webViewLoginContextWitness(method *types.SmaliMethod, path, class string) (rules.EvidenceSource, bool) {
	if method == nil {
		return rules.EvidenceSource{}, false
	}
	mk := func(line int, snippet string) (rules.EvidenceSource, bool) {
		return rules.EvidenceSource{File: path, Line: line, Class: class, Method: method.Name, Snippet: snippet}, true
	}
	// A declared onReceivedHttpAuthRequest override alone proves nothing:
	// SDK WebViewClients (e.g. AdMob signal generation) override it only to
	// delegate to super behind a feature flag. The credential-interception
	// surface is answering the challenge: HttpAuthHandler.proceed(user,
	// password). cancel()/super delegation supplies no credentials.
	if method.Name == "onReceivedHttpAuthRequest" {
		for i := range method.Invokes {
			inv := &method.Invokes[i]
			if strings.Contains(inv.Class, "HttpAuthHandler") && inv.Method == "proceed" {
				return mk(inv.Line, fmt.Sprintf("%d: %s", inv.Line, firstNonEmpty(inv.Raw, inv.FullSignature())))
			}
		}
		// No credential supply here; fall through so a login URL or
		// credential-form string in this method can still qualify it.
	}
	webViewTouch := false
	for i := range method.Invokes {
		inv := &method.Invokes[i]
		if strings.Contains(inv.Class, "HttpAuthHandler") && inv.Method == "proceed" {
			return mk(inv.Line, fmt.Sprintf("%d: %s", inv.Line, firstNonEmpty(inv.Raw, inv.FullSignature())))
		}
		if strings.Contains(inv.Class, "WebView") || inv.Method == "loadUrl" || inv.Method == "evaluateJavascript" || inv.Method == "shouldOverrideUrlLoading" {
			webViewTouch = true
		}
	}
	if !webViewTouch {
		return rules.EvidenceSource{}, false
	}
	name := strings.ToLower(method.Name)
	if strings.Contains(name, "login") || strings.Contains(name, "signin") || strings.Contains(name, "sign-in") {
		return mk(method.LineStart, fmt.Sprintf("%d: %s", method.LineStart, method.FullSignature(class)))
	}
	for _, lit := range method.StringConsts {
		if loginContextString(lit.Value) {
			return mk(lit.Line, fmt.Sprintf("%d: %s", lit.Line, firstNonEmpty(lit.Raw, lit.Value)))
		}
	}
	return rules.EvidenceSource{}, false
}

func loginContextString(value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range []string{
		"password", "passwd", "credential",
		"/login", "login?", "signin", "sign-in",
		"/auth/", "auth/login", "oauth", "httpauth",
		"onreceivedhttpauthrequest",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
