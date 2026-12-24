package pipeline

import (
	"mega-analyzer/pkg/internal/rules"
	"testing"
)

func TestCapabilityEvidenceGrouping(t *testing.T) {
	a := rules.RuleEvaluationResult{RuleID: "a", Severity: "critical", Confidence: 1, Score: 90, MatchedFile: "one", Evidence: []rules.ConditionEvidence{{Type: "api_call", Expected: "setPrimaryClip"}, {Type: "api_call", Expected: "addPrimaryClipChangedListener"}}}
	b := a
	b.RuleID = "b"
	b.Evidence = append(b.Evidence, rules.ConditionEvidence{Type: "permission"})
	c := a
	c.MatchedFile = "two"
	proof := a
	proof.Evidence = append(proof.Evidence, rules.ConditionEvidence{Type: "fact"})
	got := consolidateCapabilities([]rules.RuleEvaluationResult{a, b, c, proof})
	if len(got) != 3 || got[0].FindingKind != "inventory" || len(got[0].SupportingRules) != 1 || got[2].Score != 90 || buildRuleMatch(got[0]).Explanation.Status != "needs_context" {
		t.Fatalf("%+v", got)
	}
}
func TestWitnessOrdering(t *testing.T) {
	a := rules.RuleEvaluationResult{Severity: "medium", MatchedFile: "a"}
	b := rules.RuleEvaluationResult{Severity: "high", MatchedFile: "z"}
	if strongerRuleWitness(a, b) || !strongerRuleWitness(b, a) {
		t.Fatal("file order overrode severity")
	}
}

func TestTabAppearanceIsInventory(t *testing.T) {
	r := rules.RuleEvaluationResult{Evidence: []rules.ConditionEvidence{{Type: "api_call", Expected: "CustomTabsIntent"}, {Type: "api_call", Expected: "setToolbarColor"}}}
	if consolidateCapabilities([]rules.RuleEvaluationResult{r})[0].FindingKind != "inventory" {
		t.Fatal("tab appearance")
	}
	r.Evidence = append(r.Evidence, rules.ConditionEvidence{Type: "fact"})
	if customTabAppearanceOnly(r) {
		t.Fatal("ignored further evidence")
	}
}
