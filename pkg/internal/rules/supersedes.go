package rules

import "slices"

// ApplySupersedes merges only findings with a shared concrete code witness.
// Permission overlap or a shared file alone cannot suppress another behavior.
func (e *Engine) ApplySupersedes(results []RuleEvaluationResult) []RuleEvaluationResult {
	removed := make(map[int]bool)
	for i := range results {
		if removed[i] {
			continue
		}
		rule, ok := e.GetRuleByID(results[i].RuleID)
		if !ok {
			continue
		}
		for j := range results {
			if i == j || removed[j] || !slices.Contains(rule.Supersedes, results[j].RuleID) {
				continue
			}
			if !sharedCodeWitness(results[i], results[j]) {
				continue
			}
			results[i].SupportingRules = append(results[i].SupportingRules, results[j].RuleID)
			results[i].SupportingRules = append(results[i].SupportingRules, results[j].SupportingRules...)
			results[i].Evidence = DedupeConditionEvidence(append(results[i].Evidence, results[j].Evidence...))
			for _, tag := range results[j].Tags {
				if !slices.Contains(results[i].Tags, tag) {
					results[i].Tags = append(results[i].Tags, tag)
				}
			}
			removed[j] = true
		}
	}
	out := make([]RuleEvaluationResult, 0, len(results))
	for i, item := range results {
		if !removed[i] {
			item.Evidence = DedupeConditionEvidence(item.Evidence)
			slices.Sort(item.SupportingRules)
			item.SupportingRules = slices.Compact(item.SupportingRules)
			out = append(out, item)
		}
	}
	return out
}

// Preserve separate locations and positive/negative conditions, but merge the
// same condition witness even when the contributing rule describes it twice.
func DedupeConditionEvidence(items []ConditionEvidence) []ConditionEvidence {
	type key struct {
		kind, value, file string
		line              int
		negated           bool
	}
	seen := make(map[key]int, len(items))
	out := make([]ConditionEvidence, 0, len(items))
	for _, item := range items {
		value := item.Expected
		if value == "" {
			value = item.Observed
		}
		k := key{item.Type, value, item.Source.File, item.Source.Line, item.Negated}
		if i, ok := seen[k]; ok {
			if out[i].Source.Snippet == "" {
				out[i].Source.Snippet = item.Source.Snippet
			}
			continue
		}
		seen[k] = len(out)
		out = append(out, item)
	}
	return out
}

func sharedCodeWitness(a, b RuleEvaluationResult) bool {
	for _, x := range a.Evidence {
		if x.Type == "permission" || x.Negated || x.Source.File == "" || x.Source.Line <= 0 {
			continue
		}
		for _, y := range b.Evidence {
			if y.Type != "permission" && !y.Negated && x.Source.File == y.Source.File && x.Source.Line == y.Source.Line {
				return true
			}
		}
	}
	return false
}
