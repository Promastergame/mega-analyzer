package rules

import "testing"

func TestNativeLoadingAndPermissionsDoNotEstablishDropper(t *testing.T) {
	e := loadCombosForTest(t)
	rule, ok := e.GetRuleByID("dropper_native_payload")
	if !ok || !rule.IsFileScoped() {
		t.Fatal("native library loader inventory must be scoped to the file that loads it")
	}
	ctx := &ConditionContext{Permissions: []string{"android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.INTERNET"},
		APICalls: []string{"System.loadLibrary"}}
	for _, result := range e.EvaluateAll(ctx) {
		if result.RuleID == "dropper_native_payload" {
			if result.Severity != "info" || result.Score != 0 || result.FindingKind != "inventory" {
				t.Fatalf("library loader became dropper evidence: %+v", result)
			}
			return
		}
	}
	t.Fatal("native loading inventory missing")
}
