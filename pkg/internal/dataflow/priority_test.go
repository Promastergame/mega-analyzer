package dataflow

import (
	"context"
	"mega-analyzer/pkg/internal/types"
	"testing"
)

func TestComponentMethodSurvivesBudgetBeforeAppNamespace(t *testing.T) {
	p := NewProgram(Config{MaxMethods: 1, AppPackage: "app"})
	for _, name := range []string{"app.Noise", "z.Entry"} {
		p.AddClass(name, &types.SmaliClass{Name: name, Methods: []types.SmaliMethod{{Name: "onCreate", Params: "Landroid/os/Bundle;", ReturnType: "V", Body: []string{"return-void"}}}})
	}
	p.SetPriorityClasses(map[string]int{"Lz/Entry;": 0})
	if classPriority("Lz/Entry;", p.config) >= classPriority("Lapp/Noise;", p.config) {
		t.Fatal("component must precede namespace")
	}
	p.SetExcludedPaths(map[string]bool{"app.Noise": true})
	result := p.Analyze(context.Background())
	if result.Stats.MethodsDiscovered != 1 || result.Stats.MethodsTruncated != 0 {
		t.Fatalf("SDK exclusion did not apply: %+v", result.Stats)
	}
}

func TestSDKExclusionPreservesDirectUntrustedCommand(t *testing.T) {
	p := NewProgram(DefaultConfig())
	addMethod(p, "Lsdk/Helper;", "run", "", "V", true,
		"invoke-virtual {v9, v8}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;", "move-result-object v0",
		"invoke-virtual {v9, v0}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;", "return-void")
	paths := make(map[string]bool)
	for _, method := range p.methods {
		paths[method.Path] = true
	}
	p.SetExcludedPaths(paths)
	result := p.Analyze(context.Background())
	if len(result.Findings) != 1 || result.Findings[0].Category != "command_injection" {
		t.Fatalf("SDK label hid a direct boundary: %+v", result)
	}
}
