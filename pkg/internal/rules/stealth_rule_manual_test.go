package rules

import (
	"os"
	"testing"

	"mega-analyzer/pkg/internal/configs"
)

// TestStealthKeepaliveManual evaluates the stealth_keepalive_lock rule from
// the embedded config against a context mirroring the observed dropper
// (recovered manifest perms + component-name strings). Manual probe: skipped
// unless MEGA_STEALTH_PROBE=1.
func TestStealthKeepaliveManual(t *testing.T) {
	if os.Getenv("MEGA_STEALTH_PROBE") == "" {
		t.Skip("MEGA_STEALTH_PROBE not set")
	}
	data, ok := configs.File("malware_combos.json")
	if !ok {
		t.Fatal("config missing")
	}
	e := NewEngine()
	if err := e.LoadRulesFromBytes("malware_combos.json", data); err != nil {
		t.Fatal(err)
	}
	rule, ok := e.GetRuleByID("stealth_keepalive_lock")
	if !ok {
		t.Fatal("rule missing")
	}
	t.Logf("rule fileScoped=%v minMatch=%d", rule.IsFileScoped(), rule.MinMatch)
	ctx := &ConditionContext{Facts: map[string]bool{}, Sources: map[string]map[string]EvidenceSource{}}
	ctx.Permissions = []string{"android.permission.WRITE_SECURE_SETTINGS", "android.permission.RECEIVE_BOOT_COMPLETED"}
	ctx.Strings = []string{
		"com.daily.helperturbo.activity.DeviceAdminActivity",
		"com.daily.helperturbo.service.KeepAliveDreamService",
		"com.daily.helperturbo.receiver.BootReceiver",
	}
	ctx.Build()
	res := e.EvaluateFileScopedRules(ctx)
	found := false
	for _, r := range res {
		t.Logf("fired: %s score=%d", r.RuleID, r.Score)
		if r.RuleID == "stealth_keepalive_lock" {
			found = true
		}
	}
	if !found {
		t.Fatal("stealth rule did not fire")
	}
}
