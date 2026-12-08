package rules

import "testing"

func TestSupersedesRequiresSharedCodeWitness(t *testing.T) {
	e := NewEngine()
	rule := &Rule{ID: "specific", Supersedes: []string{"base"}}
	e.ruleByID["specific"] = rule
	for _, tc := range []struct {
		name, kind string
		line       int
		want       int
	}{{"same_sink", "api_call", 12, 1}, {"different_sink", "api_call", 13, 2}, {"shared_permission", "permission", 12, 2}, {"unknown_line", "api_call", 0, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			items := []RuleEvaluationResult{{RuleID: "specific", Evidence: []ConditionEvidence{{Type: tc.kind, Source: EvidenceSource{File: "App.smali", Line: 12}}}}, {RuleID: "base", Tags: []string{"relay"}, Evidence: []ConditionEvidence{{Type: tc.kind, Source: EvidenceSource{File: "App.smali", Line: tc.line}}}}}
			got := e.ApplySupersedes(items)
			if len(got) != tc.want {
				t.Fatalf("got %+v", got)
			}
			if len(got) == 1 && (len(got[0].SupportingRules) != 1 || len(got[0].Tags) != 1) {
				t.Fatal("merge discarded rule provenance")
			}
		})
	}
}

func TestSupersedesDeduplicatesConditionsAndRetainsDistinctSites(t *testing.T) {
	e := NewEngine()
	e.ruleByID["specific"] = &Rule{ID: "specific", Supersedes: []string{"base"}}
	witness := ConditionEvidence{Type: "api_call", Expected: "sendTextMessage", Source: EvidenceSource{File: "Repo.smali", Line: 12, Snippet: "invoke"}}
	other := witness
	other.Source.Line = 13
	negative := witness
	negative.Negated = true
	items := e.ApplySupersedes([]RuleEvaluationResult{{RuleID: "specific", Evidence: []ConditionEvidence{witness}}, {RuleID: "base", Evidence: []ConditionEvidence{witness, other, negative}}})
	if len(items) != 1 || len(items[0].Evidence) != 3 {
		t.Fatalf("duplicate merge or lost separate witness: %+v", items)
	}
}
