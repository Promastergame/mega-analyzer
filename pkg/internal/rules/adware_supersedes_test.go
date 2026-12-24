package rules

import "testing"

func TestShippedAdwareSupersedesOnlySharedCodeWitness(t *testing.T) {
	e := loadShippedRuleSets(t)
	for _, line := range []int{647, 648} {
		witness := ConditionEvidence{Type: "api_call", Expected: "WebView", Source: EvidenceSource{File: "waterfall$e.smali", Line: 647}}
		other := witness
		other.Source.Line = line
		got := e.ApplySupersedes([]RuleEvaluationResult{{RuleID: "adware_aggressive", Evidence: []ConditionEvidence{witness}}, {RuleID: "adware_hidden_browser", Evidence: []ConditionEvidence{other}}})
		if line == 647 {
			if len(got) != 1 || got[0].RuleID != "adware_hidden_browser" || len(got[0].SupportingRules) != 1 || got[0].SupportingRules[0] != "adware_aggressive" {
				t.Fatalf("duplicate adware not merged: %+v", got)
			}
		} else if len(got) != 2 {
			t.Fatalf("distinct witnesses suppressed: %+v", got)
		}
	}
}
