package dataflow

import (
	"context"
	"mega-analyzer/pkg/internal/types"
	"testing"
)

func addSourceToStringOverride(p *Program) {
	p.AddClass("smali/app/Unrelated.smali", &types.SmaliClass{Name: "app.Unrelated", SuperClass: "java.lang.Object", Methods: []types.SmaliMethod{{
		Name: "toString", ReturnType: "Ljava/lang/String;", Access: types.AccessPublic, Body: []string{
			`invoke-virtual {v9, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`, `move-result-object v0`, `return-object v0`,
		},
	}}})
}

func TestObjectToStringRestrictsFinalStringReceiverAndPreservesInput(t *testing.T) {
	for _, tc := range []struct {
		name            string
		source, unknown bool
		want            bool
	}{
		{"constant_string_trim", false, false, false},
		{"input_string_trim", true, false, true},
		{"unknown_object_keeps_app_override", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewProgram(DefaultConfig())
			addSourceToStringOverride(p)
			body := []string{}
			params := "Landroid/content/Intent;Ljava/lang/Object;"
			if tc.unknown {
				body = append(body, `move-object v0, p1`)
			} else {
				if tc.source {
					body = append(body, `invoke-virtual {p0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`, `move-result-object v0`)
				} else {
					body = append(body, `const-string v0, "fixed"`)
				}
				body = append(body, `check-cast v0, Ljava/lang/CharSequence;`, `invoke-static {v0}, Lkotlin/text/StringsKt;->trim(Ljava/lang/CharSequence;)Ljava/lang/CharSequence;`, `move-result-object v0`)
			}
			body = append(body, `invoke-virtual {v0}, Ljava/lang/Object;->toString()Ljava/lang/String;`, `move-result-object v0`, `invoke-virtual {v8, v0}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;`, `return-void`)
			addMethod(p, "Lapp/Caller;", "run", params, "V", true, body...)
			r := p.Analyze(context.Background())
			if hasCategory(r, "command_injection") != tc.want || r.Stats.LimitReached {
				t.Fatalf("want flow=%v result=%+v", tc.want, r)
			}
		})
	}
}
