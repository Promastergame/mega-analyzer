package dataflow

import (
	"context"
	"testing"
)

func TestConstantWebViewURLSurvivesDeadPayloadPadding(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []string
		want bool
	}{
		{"literal", []string{`const-string v0, "https://echallan.parivahan.gov.in/index/accused-challan"`}, false},
		{"literal_alias", []string{`const-string v1, "https://echallan.parivahan.gov.in/index/accused-challan"`, `move-object v0, v1`}, false},
		{"input", nil, true},
		{"branch_merge", []string{`if-eqz p0, :load`, `const-string v0, "https://example.org"`, `:load`}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewProgram(DefaultConfig())
			body := []string{`invoke-virtual {p0, v2}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`, `move-result-object v0`}
			body = append(body, tc.body...)
			body = append(body, `invoke-virtual {v9, v0}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V`, `return-void`, `.array-data 13`, `0x0`, `.end array-data`)
			addMethod(p, "Lapp/ChallanWebActivity;", "load", "Landroid/content/Intent;", "V", true, body...)
			r := p.Analyze(context.Background())
			if got := hasCategory(r, "webview_injection"); got != tc.want {
				t.Fatalf("webview injection=%v want=%v findings=%+v", got, tc.want, r.Findings)
			}
			if r.Stats.CFGIncompleteMethods != 0 {
				t.Fatal("dead unreferenced padding contaminated code CFG")
			}
		})
	}
}

func TestFixedExplicitServiceIntentDoesNotRedirectTaintedExtras(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before []string
		after  []string
		want   bool
	}{
		{"fixed_own_service", nil, nil, false},
		{"fixed_own_service_tainted_extra", nil, []string{`invoke-virtual {v0, v2, v3}, Landroid/content/Intent;->putExtra(Ljava/lang/String;Ljava/io/Serializable;)Landroid/content/Intent;`, `move-result-object v0`}, false},
		{"alias", nil, []string{`move-object v4, v0`, `invoke-virtual {v4, v2, v3}, Landroid/content/Intent;->putExtra(Ljava/lang/String;Ljava/io/Serializable;)Landroid/content/Intent;`, `move-result-object v0`}, false},
		{"dynamic_component_override", nil, []string{`invoke-virtual {v0, v3}, Landroid/content/Intent;->setComponent(Landroid/content/ComponentName;)Landroid/content/Intent;`}, true},
		{"unknown_escape", nil, []string{`invoke-static {v0}, Lapp/Unknown;->modify(Landroid/content/Intent;)V`}, true},
		{"escape_via_alias", nil, []string{`move-object v4, v0`, `invoke-static {v4}, Lapp/Unknown;->modify(Landroid/content/Intent;)V`}, true},
		{"selector", nil, []string{`invoke-virtual {v0, v3}, Landroid/content/Intent;->setSelector(Landroid/content/Intent;)V`}, true},
		{"branch_merge", []string{`if-eqz p0, :launch`}, []string{`:launch`}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := DefaultConfig()
			config.AppPackage = "app"
			p := NewProgram(config)
			addMethod(p, "Lapp/SyncForegroundService;", "run", "", "V", true, `return-void`)
			body := []string{`invoke-virtual {p0}, Lcom/google/firebase/messaging/RemoteMessage;->getData()Ljava/util/Map;`, `move-result-object v0`, `move-object v3, v0`}
			body = append(body, tc.before...)
			body = append(body, `new-instance v0, Landroid/content/Intent;`, `const-class v1, Lapp/SyncForegroundService;`, `invoke-direct {v0, p1, v1}, Landroid/content/Intent;-><init>(Landroid/content/Context;Ljava/lang/Class;)V`)
			body = append(body, `invoke-virtual {v0, v2, v3}, Landroid/content/Intent;->putExtra(Ljava/lang/String;Ljava/io/Serializable;)Landroid/content/Intent;`, `move-result-object v0`)
			body = append(body, tc.after...)
			body = append(body, `invoke-virtual {p1, v0}, Landroid/content/Context;->startService(Landroid/content/Intent;)Landroid/content/ComponentName;`, `return-void`, `.array-data 13`, `0x0`, `.end array-data`)
			addMethod(p, "Lapp/MyMessagingService;", "dispatch", "Lcom/google/firebase/messaging/RemoteMessage;Landroid/content/Context;", "V", true, body...)
			r := p.Analyze(context.Background())
			if got := hasCategory(r, "intent_redirection"); got != tc.want {
				t.Fatalf("intent redirection=%v want=%v findings=%+v", got, tc.want, r.Findings)
			}
		})
	}
}

func TestNumericSwitchCanBypassLocalConstantProof(t *testing.T) {
	for _, kind := range []string{"packed", "sparse"} {
		t.Run(kind, func(t *testing.T) {
			p := NewProgram(DefaultConfig())
			body := []string{`invoke-virtual {p0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`, `move-result-object v0`,
				kind + `-switch p1, :cases`, `const-string v0, "https://example.org"`, `invoke-virtual {v9, v0}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V`, `return-void`, `:cases`}
			if kind == "packed" {
				body = append(body, `.packed-switch 0x0`, `+5`, `.end packed-switch`)
			} else {
				body = append(body, `.sparse-switch`, `0x0 -> +5`, `.end sparse-switch`)
			}
			addMethod(p, "Lapp/Web;", "load", "Landroid/content/Intent;I", "V", true, body...)
			r := p.Analyze(context.Background())
			if !hasCategory(r, "webview_injection") {
				t.Fatalf("numeric switch skipped constant assignment but flow was erased: %+v", r)
			}
			if (&sliceState{}).localFixedExplicitIntent(methodData{Body: body}, 4, "v0", "app", p.classes) {
				t.Fatal("fixed Intent proof crossed numeric switch")
			}
		})
	}
}

func TestUnknownBranchDoesNotEstablishConstantWebViewSafety(t *testing.T) {
	p := NewProgram(DefaultConfig())
	addMethod(p, "Lapp/Web;", "load", "Landroid/content/Intent;", "V", true,
		`invoke-virtual {p0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`, `move-result-object v0`,
		`goto :missing`, `const-string v0, "https://example.org"`, `invoke-virtual {v9, v0}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V`, `return-void`)
	r := p.Analyze(context.Background())
	if !r.Stats.LimitReached || !hasCategory(r, "webview_injection") {
		t.Fatalf("unsupported graph treated as proof of safety: %+v", r)
	}
}
