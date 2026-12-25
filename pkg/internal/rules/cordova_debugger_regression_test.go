package rules

import "testing"

// Regression: Apache Cordova's PluginManager calls
// Debug.isDebuggerConnected() only to widen a slow-plugin warning
// timeout. That single invoke used to satisfy two conditions of
// evasion_debugger_detection (isDebuggerConnected + android.os.Debug)
// and light the whole Evasion column. The rule now needs two
// independent signals.
func TestCordovaDebuggerCallAloneDoesNotFireEvasionRule(t *testing.T) {
	e := loadCombosForTest(t)
	for _, tc := range []struct {
		name string
		ctx  *ConditionContext
		want bool
	}{
		{
			name: "cordova boilerplate single invoke",
			ctx: &ConditionContext{
				APICalls: []string{"android.os.Debug.isDebuggerConnected"},
			},
			want: false,
		},
		{
			name: "debugger check plus TracerPid",
			ctx: &ConditionContext{
				APICalls: []string{"android.os.Debug.isDebuggerConnected"},
				Strings:  []string{"/proc/self/status TracerPid"},
			},
			want: true,
		},
		{
			name: "waitingForDebugger plus ptrace",
			ctx: &ConditionContext{
				APICalls: []string{"android.os.Debug.waitingForDebugger", "ptrace"},
			},
			want: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fired := false
			for _, res := range e.EvaluateFileScopedRules(tc.ctx) {
				if res.RuleID == "evasion_debugger_detection" {
					fired = true
				}
			}
			if fired != tc.want {
				t.Fatalf("evasion_debugger_detection fired=%v want=%v", fired, tc.want)
			}
		})
	}
}
