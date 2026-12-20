package codescan

import (
	"testing"
)

// Regression: stock cordova.js mentions addJavascriptInterface, exec()
// and documentation URLs in comments/JSDoc and calls its own internal
// exec bridge — none of that is a finding. Real app code still fires.
func TestCordovaStockFileNoCommentOrBridgeFalsePositives(t *testing.T) {
	payload := `
/* Licensed under Apache License http://www.apache.org/licenses/LICENSE-2.0
 * This is used pre-JellyBean, where addJavascriptInterface() is disabled.
 */
// If we ever catch this firing, we'll need to queue up exec()s
throw new Error('exec() called without bridgeSecret');
var x = (/\(\s*([^)]*?)\s*\)/).exec(callee)[1];
var msgs = nativeApiProvider.get().exec(bridgeSecret, service, action, callbackId, argsJson);
exec(null, null, APP_PLUGIN_NAME, 'show', []);
eval(message.slice(1));
/* based on http://jsperf.com/b64tests */
`
	res := Scan("assets/www/cordova.js", "javascript", []byte(payload))
	for _, f := range res.Findings {
		switch f.ID {
		case "js/jsinterface", "js/exec", "js/eval":
			t.Errorf("cordova.js false positive %s (%s): %q", f.ID, f.Severity, f.Snippet)
		case "net/external-url":
			t.Errorf("comment URL became a network finding: %q", f.Snippet)
		}
	}

	// Positive controls in app code still fire.
	app := Scan("assets/www/js/plugins/MyPlugin.js", "javascript", []byte(`
webView.addJavascriptInterface(new Bridge(), "android");
const { exec } = require("child_process");
exec("ls -la");
`))
	want := map[string]bool{"js/jsinterface": false, "js/exec": false}
	for _, f := range app.Findings {
		if _, ok := want[f.ID]; ok {
			want[f.ID] = true
		}
	}
	for id, found := range want {
		if !found {
			t.Errorf("real app-code %s lost after FP fixes", id)
		}
	}
}
