package pipeline

import (
	"slices"
	"strconv"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func normalizeRuntimeLoadingMatches(result *types.AnalysisResult) {
	type site struct {
		file string
		line int
	}
	mediaSites := make(map[site]bool)
	for _, match := range result.RuleMatches {
		if match.Metadata["rule_id"] == finding.RuleMediaLoaderTarget && match.Metadata["finding_kind"] == "malware" {
			mediaSites[site{match.File, match.Line}] = true
		}
	}
	normalize := func(match *types.Match) {
		id := match.Metadata["rule_id"]
		if id != "dropper_dex_loading" && id != "dropper_reflection_loading" {
			return
		}
		if id == "dropper_reflection_loading" && !hasPayloadInvocation(match.Evidence) {
			if chain, loc := matchedPayloadInvocation(result.Files[match.File], match); chain != nil {
				match.Evidence = append(match.Evidence, chain.evidence(loc)...)
			}
		}
		if id == "dropper_reflection_loading" && hasPayloadInvocation(match.Evidence) {
			// Keep the witnesses on both rule views but score a load site once.
			for _, ev := range match.Evidence {
				if ev.Type == "loader_target" && mediaSites[site{ev.Location.File, ev.Location.Line}] {
					if !slices.ContainsFunc(match.Evidence, coversMediaLoader) {
						match.Evidence = append(match.Evidence, finding.NewEvidence("scored_by", "Scored with the recovered DEX at this load site", finding.RuleMediaLoaderTarget, ev.Location))
					}
					break
				}
			}
		}
		item := normalizeRuntimeLoadingFinding(finding.Finding{RuleID: id, Explanation: match.Explanation, Evidence: match.Evidence})
		match.Category, match.Severity, match.Score, match.IsCritical = types.CategoryDynamicLoad, types.SeverityInfo, 0, false
		match.Text, match.Context, match.Explanation = item.Title, item.Description, item.Explanation
		meta := make(map[string]string, len(match.Metadata))
		for key, value := range match.Metadata {
			meta[key] = value
		}
		meta["rule_name"], meta["description"], meta["finding_kind"] = item.Title, item.Description, string(item.Kind)
		meta["rule_category"] = "runtime_loading"
		meta["references"], meta["tags"] = "Android developer documentation: Dynamic code loading", "dynamic_loading, api_observation"
		if item.Kind == finding.KindMalware {
			match.Category, match.Severity, match.Score = types.CategoryMalware, types.SeverityMedium, 40
			meta["tags"] = "dynamic_loading, reflective_invocation"
		}
		meta["severity"], meta["score"] = item.Severity, strconv.Itoa(int(match.Score))
		match.Metadata = meta
	}
	for i := range result.RuleMatches {
		normalize(&result.RuleMatches[i])
	}
	for _, file := range result.Files {
		if file != nil {
			for i := range file.Matches {
				normalize(&file.Matches[i])
			}
		}
	}
}

func coversMediaLoader(ev finding.Evidence) bool {
	return ev.Type == "scored_by" && ev.Snippet == finding.RuleMediaLoaderTarget
}

// Generic API matches and old exports can only score with a linked invocation.
func normalizeRuntimeLoadingFinding(item finding.Finding) finding.Finding {
	if item.RuleID != "dropper_dex_loading" && item.RuleID != "dropper_reflection_loading" {
		return item
	}
	item.Kind, item.Severity = finding.KindInventory, "info"
	item.Category = string(types.CategoryDynamicLoad)
	item.CWE, item.MASVS = nil, nil
	if item.RuleID == "dropper_reflection_loading" && hasPayloadInvocation(item.Evidence) {
		item.Kind, item.Severity, item.Category = finding.KindMalware, "medium", string(types.CategoryMalware)
		item.Title = "Reflective invocation of a dynamically loaded class"
		item.Description = "The DEX loader resolves a literal class. The application obtains a method from that class and invokes it on an instance of the same class."
		item.Explanation = &finding.Explanation{Status: "candidate", Summary: item.Description,
			Limitations: []string{"Payload origin, intent and runtime execution require independent evidence."}}
		if slices.ContainsFunc(item.Evidence, coversMediaLoader) {
			item.Kind, item.Severity, item.Category = finding.KindInventory, "info", string(types.CategoryDynamicLoad)
			item.Explanation.Status = "observation"
			item.Explanation.Conditions = []string{"The recovered DEX finding scores this invocation."}
		}
		return item
	}
	item.Title = "Runtime payload loading with network capability"
	item.Description = "A dynamic DEX loader API and declared network capability are present. Executable origin, trust boundary and a network-to-loader transfer have not been established."
	if item.RuleID == "dropper_reflection_loading" {
		item.Title = "Runtime payload class loading and reflective invocation"
		item.Description = "Class-loader and reflection API references provide a review entry point. Their object/argument linkage, executable origin and runtime result require verification."
	}
	explanation := &finding.Explanation{Status: "needs_context", Summary: item.Description}
	if item.Explanation != nil {
		explanation.Conditions = append([]string(nil), item.Explanation.Conditions...)
	}
	explanation.Limitations = []string{"These generic loading/reflection capabilities do not establish downloaded or attacker-controlled code, execution, malicious purpose or an ATT&CK technique."}
	explanation.NextChecks = []string{"Trace the loader input and loaded object through class resolution/invocation, establish executable origin and integrity, and inspect the recovered payload before classifying a threat."}
	item.Explanation = explanation
	return item
}
