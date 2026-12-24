package rules

import (
	"testing"

	"mega-analyzer/pkg/internal/configs"
)

// loadCombosForTest loads the embedded malware combo set.
func loadCombosForTest(t *testing.T) *Engine {
	t.Helper()
	data, ok := configs.File("malware_combos.json")
	if !ok {
		t.Fatal("embedded malware_combos.json missing")
	}
	e := NewEngine()
	if err := e.LoadRulesFromBytes("malware_combos.json", data); err != nil {
		t.Fatal(err)
	}
	return e
}

// TestWebviewInstallLureComboFires pins the module.webview_install_lure
// contract: JS bridge + evaluateJavascript + the unknown-sources action in
// ONE file context. The action constant keeps its manifest casing
// (token matching is case-sensitive; recovered StringFog values arrive
// unmodified — observed: android.settings.MANAGE_UNKNOWN_APP_SOURCES).
func TestWebviewInstallLureComboFires(t *testing.T) {
	e := loadCombosForTest(t)
	ctx := &ConditionContext{
		APICalls: []string{"addJavascriptInterface", "evaluateJavascript"},
		Strings:  []string{"android.settings.MANAGE_UNKNOWN_APP_SOURCES"},
	}
	fired := false
	for _, res := range e.EvaluateFileScopedRules(ctx) {
		if res.RuleID == "module.webview_install_lure" {
			fired = true
		}
	}
	if !fired {
		t.Fatal("webview install lure combo did not fire on co-located evidence")
	}
}

// TestAntiAutomationComboFires pins the Appium/UIAutomator detection-pool
// rule (farm-package names recovered from StringFog pools).
func TestAntiAutomationComboFires(t *testing.T) {
	e := loadCombosForTest(t)
	ctx := &ConditionContext{
		Strings: []string{"io.appium.settings", "io.appium.uiautomator2.server"},
	}
	fired := false
	for _, res := range e.EvaluateFileScopedRules(ctx) {
		if res.RuleID == "evasion_anti_automation" {
			fired = true
		}
	}
	if !fired {
		t.Fatal("anti-automation combo did not fire on two farm-package markers")
	}
}

// TestAntiFridaDetectionPoolFires pins the maps-marker pool rule: gum-js-loop
// + frida-server are instrumentation DETECTION strings, not tooling.
func TestAntiFridaDetectionPoolFires(t *testing.T) {
	e := loadCombosForTest(t)
	ctx := &ConditionContext{
		Strings: []string{"gum-js-loop", "/data/local/tmp/frida-server"},
	}
	fired := false
	for _, res := range e.EvaluateFileScopedRules(ctx) {
		if res.RuleID == "evasion_anti_frida" {
			fired = true
		}
	}
	if !fired {
		t.Fatal("anti-frida detection pool did not fire on runtime markers")
	}
}

func TestRootkitSuExecutionRequiresShellCommand(t *testing.T) {
	e := loadCombosForTest(t)
	for _, tc := range []struct {
		name    string
		strings []string
		want    bool
	}{
		{name: "which_su_probe", strings: []string{"which su", "/data/local/su", "/system/app/Superuser.apk", "/sbin/su"}},
		{name: "bare_su_probe", strings: []string{"su"}},
		{name: "root_shell_command", strings: []string{"su -c id"}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := &ConditionContext{
				APICalls: []string{"Runtime.getRuntime", "exec"},
				Strings:  tc.strings,
			}
			fired := false
			for _, result := range e.EvaluateFileScopedRules(ctx) {
				if result.RuleID == "rootkit_su_execution" {
					fired = true
				}
			}
			if fired != tc.want {
				t.Fatalf("rootkit_su_execution fired=%v want=%v for strings %q", fired, tc.want, tc.strings)
			}
		})
	}
}
