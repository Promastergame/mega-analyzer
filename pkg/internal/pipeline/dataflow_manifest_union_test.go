package pipeline

import (
	"context"
	"mega-analyzer/pkg/internal/dataflow"
	"mega-analyzer/pkg/internal/types"
	"testing"
)

func TestDataFlowSeedUnionRetainsNestedExportedReceiver(t *testing.T) {
	known, public := unionDataFlowManifestSets(map[string]struct{}{"outer/Private": {}}, map[string]struct{}{}, map[string]scopedManifestComponentSet{
		"nested.apk": {components: map[string]struct{}{"nested/Receiver": {}}, exported: map[string]struct{}{"nested.Receiver": {}}},
	})
	p := dataflow.NewProgram(dataflow.DefaultConfig())
	p.SetManifestComponents(known)
	p.SetExportedComponents(public)
	p.AddClass("recovered/nested.apk/Receiver.smali", &types.SmaliClass{Name: "nested.Receiver", Methods: []types.SmaliMethod{{Name: "onReceive", Params: "Landroid/content/Context;Landroid/content/Intent;", ReturnType: "V", Access: types.AccessPublic, Body: []string{
		`invoke-virtual {p1, p2}, Landroid/content/Context;->startActivity(Landroid/content/Intent;)V`, `return-void`,
	}}}})
	r := p.Analyze(context.Background())
	if len(r.Findings) != 1 || r.Findings[0].Category != "intent_redirection" {
		t.Fatalf("nested exported source lost: %+v", r)
	}
}

func TestPrivateActivityResultIsNotAnInternalLifecycleInput(t *testing.T) {
	flow := types.DataFlowFinding{Category: "intent_redirection", Label: uint64(dataflow.LabelIntent)}
	if isPrivateComponentIntentFlow(flow, "app/PrivateActivity", "onActivityResult(IILandroid/content/Intent;)V", map[string]struct{}{"app/PrivateActivity": {}}, map[string]struct{}{}) {
		t.Fatal("private Activity can receive an attacker-controlled result from an external Activity")
	}
}
