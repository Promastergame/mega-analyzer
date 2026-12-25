package dataflow

import (
	"context"
	"testing"
)

func TestMalformedPayloadSuffixDoesNotPoisonCodeCFG(t *testing.T) {
	for _, tc := range []struct {
		name           string
		body           []string
		wantIncomplete bool
	}{
		{"dead_suffix", []string{`const-string v0, "fixed"`, `return-object v0`, `.array-data 17`, `0x0`, `.end array-data`}, false},
		{"dead_nop_before_suffix", []string{`return-void`, `nop`, `.array-data 13`, `0x0`, `.end array-data`}, false},
		{"referenced_by_label", []string{`fill-array-data v0, :data`, `return-void`, `:data`, `.array-data 13`, `0x0`, `.end array-data`}, true},
		{"referenced_by_code_unit_offset", []string{`fill-array-data v0, +4`, `return-void`, `.array-data 13`, `0x0`, `.end array-data`}, true},
		{"branch_to_data", []string{`goto :data`, `return-void`, `:data`, `.array-data 13`, `0x0`, `.end array-data`}, true},
		{"reachable_fallthrough", []string{`const/4 v0, 0x0`, `.array-data 13`, `0x0`, `.end array-data`}, true},
		{"code_after_payload", []string{`goto :exit`, `.array-data 13`, `0x0`, `.end array-data`, `:exit`, `return-void`}, true},
		{"unterminated_data", []string{`return-void`, `.array-data 13`, `0x0`}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := buildMethodCFG(methodData{Body: tc.body}, context.Background())
			if g.incomplete != tc.wantIncomplete {
				t.Fatalf("incomplete=%v want=%v", g.incomplete, tc.wantIncomplete)
			}
		})
	}
}

func TestDeadPayloadKeepsExplicitServiceCallerPrecise(t *testing.T) {
	p := NewProgram(DefaultConfig())
	addMethod(p, "Lapp/SyncForegroundService;", "safeStart", "Landroid/content/Context;Landroid/content/Intent;", "V", true,
		`if-eqz p0, :fallback`,
		`invoke-virtual {p0, p1}, Landroid/content/Context;->startService(Landroid/content/Intent;)Landroid/content/ComponentName;`,
		`return-void`, `:fallback`,
		`invoke-virtual {p0, p1}, Landroid/content/Context;->startService(Landroid/content/Intent;)Landroid/content/ComponentName;`,
		`return-void`, `.array-data 11`, `0x0`, `.end array-data`)
	addMethod(p, "Lapp/SyncForegroundService;", "start", "Landroid/content/Context;", "V", true,
		`new-instance v0, Landroid/content/Intent;`, `const-class v1, Lapp/SyncForegroundService;`,
		`invoke-direct {v0, p0, v1}, Landroid/content/Intent;-><init>(Landroid/content/Context;Ljava/lang/Class;)V`,
		`invoke-static {p0, v0}, Lapp/SyncForegroundService;->safeStart(Landroid/content/Context;Landroid/content/Intent;)V`,
		`return-void`, `.array-data 15`, `0x0`, `.end array-data`)
	addMethod(p, "Lapp/MyMessagingService;", "onMessageReceived", "Lcom/google/firebase/messaging/RemoteMessage;", "V", false,
		`invoke-virtual {p1}, Lcom/google/firebase/messaging/RemoteMessage;->getData()Ljava/util/Map;`, `move-result-object v0`,
		`move-object v0, p0`, `invoke-static {v0}, Lapp/SyncForegroundService;->start(Landroid/content/Context;)V`,
		`return-void`, `.array-data 17`, `0x0`, `.end array-data`)
	r := p.Analyze(context.Background())
	if hasCategory(r, "intent_redirection") || r.Stats.CFGIncompleteMethods != 0 || r.Stats.SliceLimitReached {
		t.Fatalf("dead padding polluted fixed service routing: %+v", r)
	}
}
