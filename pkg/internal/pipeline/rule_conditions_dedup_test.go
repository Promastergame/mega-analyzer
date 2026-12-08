package pipeline

import (
	"fmt"
	"slices"
	"testing"

	"mega-analyzer/pkg/internal/rules"
)

func TestRuleConditionsDeduplicateGraphFactWitnesses(t *testing.T) {
	for _, tc := range []struct {
		ruleID    string
		witnesses int
	}{
		{"bank_c2_firebase", 13},
		{"c2_websocket", 8},
	} {
		t.Run(tc.ruleID, func(t *testing.T) {
			res := rules.RuleEvaluationResult{RuleID: tc.ruleID, RuleName: tc.ruleID}
			res.Evidence = append(res.Evidence, rules.ConditionEvidence{
				Type: "api_call", Expected: "RemoteMessage", Source: rules.EvidenceSource{File: "Message.smali", Line: 10},
			})
			for i := range tc.witnesses {
				res.Evidence = append(res.Evidence, rules.ConditionEvidence{
					Type: "fact", Expected: "linked.remote_sensitive_dispatch",
					Source: rules.EvidenceSource{File: fmt.Sprintf("Dispatch%d.smali", i), Line: i + 1},
				})
			}
			res.Evidence = append(res.Evidence, rules.ConditionEvidence{
				Type: "permission", Expected: "android.permission.INTERNET", Source: rules.EvidenceSource{File: "AndroidManifest.xml", Line: 3},
			})
			match := buildRuleMatch(res)
			want := []string{
				"Matched api_call: RemoteMessage",
				"Matched fact: linked.remote_sensitive_dispatch",
				"Matched permission: android.permission.INTERNET",
			}
			if match.Explanation == nil || !slices.Equal(match.Explanation.Conditions, want) {
				t.Fatalf("conditions lost their distinct values or stable order: %+v", match.Explanation)
			}
			if len(match.Evidence) != len(res.Evidence) {
				t.Fatalf("deduplicating conditions removed distinct witnesses: got %d, want %d", len(match.Evidence), len(res.Evidence))
			}
			for i, witness := range res.Evidence {
				if got := match.Evidence[i].Location; got.File != witness.Source.File || got.Line != witness.Source.Line {
					t.Fatalf("witness %d lost its source: %+v", i, got)
				}
			}
		})
	}
}
