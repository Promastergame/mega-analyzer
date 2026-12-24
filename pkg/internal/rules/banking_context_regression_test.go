package rules

import (
	"testing"

	"mega-analyzer/pkg/internal/configs"
)

func TestBankEmulatorFindingRequiresBankingTargetingAndOTPContext(t *testing.T) {
	e := NewEngine()
	for _, name := range []string{"banking_threats.json", "malware_combos.json"} {
		data, ok := configs.File(name)
		if !ok {
			t.Fatalf("rule set %s missing", name)
		}
		if err := e.LoadRulesFromBytes(name, data); err != nil {
			t.Fatal(err)
		}
	}
	byID := func(ctx *ConditionContext) map[string]RuleEvaluationResult {
		out := make(map[string]RuleEvaluationResult)
		for _, result := range e.EvaluateAll(ctx) {
			out[result.RuleID] = result
		}
		return out
	}

	// Generic SDK/device compatibility markers remain visible as inventory,
	// without being upgraded to a banking trojan finding.
	generic := &ConditionContext{Strings: []string{"generic", "google_sdk", "goldfish"}}
	findings := byID(generic)
	if item, exists := findings["evasion_emulator_detection"]; !exists || item.Severity != "info" || item.Score != 0 {
		t.Fatalf("generic emulator strings should remain a single zero-risk inventory: %+v", findings)
	}
	if _, exists := findings["bank_evasion_emulator_banking_targeting"]; exists {
		t.Fatalf("generic emulator strings were upgraded without banking evidence: %+v", findings)
	}

	// Bank/payment target package references plus OTP notification content
	// handling and cancellation create a banking context for the emulator
	// inventory. The correlation is APK-wide because these behaviors usually
	// live in separate classes.
	banking := &ConditionContext{
		Permissions: []string{
			"android.permission.INTERNET",
			"android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
		},
		APICalls: []string{"Build.FINGERPRINT", "Build.MODEL", "cancelNotification"},
		Strings:  []string{"generic", "google_sdk", "goldfish", "com.eg.android.AlipayGphone", "com.unionpay", "OTP", "android.title", "android.text"},
	}
	findings = byID(banking)
	if item, exists := findings["bank_evasion_emulator_banking_targeting"]; !exists || item.Severity != "high" {
		t.Fatalf("banking-targeting and OTP positive control not detected: %+v", findings)
	}

	for _, negative := range []*ConditionContext{
		{Strings: []string{"generic", "google_sdk", "goldfish", "com.eg.android.AlipayGphone", "com.unionpay"}},
		{Permissions: banking.Permissions, APICalls: banking.APICalls, Strings: []string{"generic", "google_sdk", "goldfish", "com.eg.android.AlipayGphone", "OTP", "android.title", "android.text"}},
	} {
		if got := byID(negative); got["bank_evasion_emulator_banking_targeting"].RuleID != "" {
			t.Fatalf("bank emulator correlation fired without the complete financial target + OTP suppression context: %+v", got)
		}
	}
}

func TestBankingScreenshotFindingRequiresFinancialAppTargeting(t *testing.T) {
	e := NewEngine()
	for _, name := range []string{"banking_threats.json", "malware_combos.json"} {
		data, ok := configs.File(name)
		if !ok {
			t.Fatalf("rule set %s missing", name)
		}
		if err := e.LoadRulesFromBytes(name, data); err != nil {
			t.Fatal(err)
		}
	}
	byID := func(ctx *ConditionContext) map[string]RuleEvaluationResult {
		out := make(map[string]RuleEvaluationResult)
		for _, result := range e.EvaluateAll(ctx) {
			out[result.RuleID] = result
		}
		return out
	}

	// A screen recorder has capture APIs and network access, but no banking
	// target selection or foreground app monitoring.
	generic := &ConditionContext{
		Permissions: []string{"android.permission.INTERNET"},
		APICalls:    []string{"MediaProjection", "createScreenCaptureIntent"},
	}
	findings := byID(generic)
	if item, exists := findings["bank_cred_screenshot_capture"]; !exists || item.Severity != "info" || item.Score != 0 || item.FindingKind != "inventory" {
		t.Fatalf("generic screen capture should remain an unscored inventory: %+v", findings)
	}
	if _, exists := findings["bank_cred_screenshot_targeted_capture"]; exists {
		t.Fatalf("generic screen capture was classified as targeted banking capture: %+v", findings)
	}

	// Screen capture plus a11y foreground monitoring and multiple financial
	// app targets supports the separate correlated capability finding.
	targeted := &ConditionContext{
		Permissions: []string{"android.permission.INTERNET", "android.permission.BIND_ACCESSIBILITY_SERVICE"},
		APICalls: []string{
			"MediaProjection", "createScreenCaptureIntent",
			"TYPE_WINDOW_STATE_CHANGED", "getPackageName",
		},
		Strings: []string{"com.eg.android.AlipayGphone", "com.unionpay"},
	}
	findings = byID(targeted)
	if item, exists := findings["bank_cred_screenshot_targeted_capture"]; !exists || item.Severity != "high" || item.FindingKind != "malware" {
		t.Fatalf("financial app targeting and foreground monitoring did not corroborate capture: %+v", findings)
	}

	// Target package names by themselves do not turn generic capture APIs into
	// a banking threat.
	noMonitor := &ConditionContext{
		Permissions: []string{"android.permission.INTERNET"},
		APICalls:    []string{"MediaProjection", "createScreenCaptureIntent"},
		Strings:     []string{"com.eg.android.AlipayGphone", "com.unionpay"},
	}
	if got := byID(noMonitor); got["bank_cred_screenshot_targeted_capture"].RuleID != "" {
		t.Fatalf("financial package strings without foreground monitoring became targeted capture: %+v", got)
	}
}
