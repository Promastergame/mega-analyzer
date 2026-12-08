package report

// ═══════════════════════════════════════════════════════════════════════════════
// REASONING CHAIN — source-based review context for HOTSPOTS only.
//
// Every hotspot card in REPORT.html shows *why* the engine flagged the file:
// the trigger it saw, an interpretation, other matches, limitations, the
// scoped GNN observation, and a review priority. Built from data the analysis
// produced — zero extra scan cost.
// ═══════════════════════════════════════════════════════════════════════════════

import (
	"fmt"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// ChainStepView is one node of a hotspot's reasoning chain.
type ChainStepView struct {
	Kind   string // trigger | hypothesis | support | counter | ml | verdict
	Title  string
	Detail string
	Tag    string // small badge, e.g. "signal 0.61", "abstain", "context"
}

func (b *ViewBuilder) buildReasoningChain(hs types.Hotspot) []ChainStepView {
	steps := make([]ChainStepView, 0, 6)
	conf := estimateConfidence(hs)

	// 1 · Trigger — the strongest concrete signal we actually saw.
	trigger := ""
	if len(hs.DecisionPoints) > 0 {
		best := hs.DecisionPoints[0]
		for _, dp := range hs.DecisionPoints {
			if dp.Confidence > best.Confidence {
				best = dp
			}
		}
		trigger = best.Description
		if trigger == "" {
			trigger = best.Method
		}
	}
	if trigger == "" && len(hs.Reasons) > 0 {
		trigger = b.opts.Language.reportLabel(hs.Reasons[0])
	}
	if trigger == "" {
		trigger = fmt.Sprintf(b.opts.Language.text("File matches: %d"), hs.MatchCount)
	}
	steps = append(steps, ChainStepView{
		Kind: "trigger", Title: b.opts.Language.text("Trigger"),
		Detail: trigger,
		Tag:    fmt.Sprintf(b.opts.Language.text("signal strength %.2f"), conf),
	})

	// 2 · Interpretation — category vocabulary cannot establish a license
	// bypass, tampering or malware behavior on its own.
	catInfo := types.GetCategoryInfo(mainCategory(hs))
	steps = append(steps, ChainStepView{
		Kind: "hypothesis", Title: b.opts.Language.text("What to check"),
		Detail: b.hypothesisForCategory(mainCategory(hs)),
		Tag:    catInfo.Name,
	})

	// 3 · Other matches may overlap the trigger; their count alone does not
	// establish independent corroboration or distinct incidents.
	if hs.MatchCount > 1 {
		detail := fmt.Sprintf(b.opts.Language.text("File matches: %d. Priority matches: %d. Multiple matches may refer to one operation."), hs.MatchCount, hs.CriticalCount)
		if len(hs.Reasons) > 1 {
			detail += " " + b.opts.Language.text("Additional context:") + " " + truncateString(strings.Join(hs.Reasons[1:], "; "), 160)
		}
		steps = append(steps, ChainStepView{
			Kind: "support", Title: b.opts.Language.text("Other matches"),
			Detail: detail,
			Tag:    fmt.Sprintf(b.opts.Language.text("references: %d"), hs.MatchCount),
		})
	}

	// 4 · A missing piracy result is relevant only to a piracy hypothesis.
	// It is not counter-evidence for loading code, network access or SMS use,
	// and this explanatory view does not apply numerical score deductions.
	if isLicensingGroup(catInfo.Group) && (b.result.Piracy == nil || b.result.Piracy.Confidence < 0.5) {
		steps = append(steps, ChainStepView{
			Kind: "counter", Title: b.opts.Language.text("Limitations"),
			Detail: b.opts.Language.text("A license bypass has not been established. Inspect the file in context."),
			Tag:    "unconfirmed",
		})
	} else {
		steps = append(steps, ChainStepView{
			Kind: "counter", Title: b.opts.Language.text("Limitations"),
			Detail: b.opts.Language.text("Inspect the caller and the origin of its inputs to determine whether this operation can run."),
			Tag:    "static evidence",
		})
	}

	// 5 · GNN cross-check — per-file when available, else global abstention.
	gnnDetail := b.opts.Language.text("The licensing model found no protection indicators in this file.")
	gnnTag := "abstain"
	for _, gf := range b.result.GNNFindings {
		// Dummy-weight findings never confirm anything: a random network's
		// output must not upgrade a verdict.
		if gf.Dummy {
			continue
		}
		if gf.FilePath != "" && gf.FilePath == hs.Path {
			gnnDetail = fmt.Sprintf(b.opts.Language.text("The licensing model assigned class %s to method %s (score %.2f). Execution requires separate evidence."), gf.VulnClass, gf.Method, gf.Confidence)
			gnnTag = "prediction"
			break
		}
	}
	if isLicensingGroup(catInfo.Group) || gnnTag == "prediction" {
		steps = append(steps, ChainStepView{
			Kind: "ml", Title: b.opts.Language.text("Model prediction"), Detail: gnnDetail, Tag: gnnTag,
		})
	}

	// 6 · Review priority from the existing heuristic; not calibrated risk.
	verdict := b.opts.Language.text("Low priority. This file provides context for related findings.")
	tag := "context"
	switch {
	case hs.ActionableCount > 0:
		verdict = fmt.Sprintf(b.opts.Language.text("Distinct threats and vulnerabilities: %d. Highest severity: %s. Check the conditions at the cited location."), hs.ActionableCount, b.opts.Language.findingSeverityLabel(hs.StrongestSeverity))
		tag = "review"
	case conf >= 0.7 && hs.CriticalCount > 0:
		verdict = b.opts.Language.text("High priority. Check the conditions at the cited code location.")
		tag = "review"
	case conf >= 0.45:
		verdict = b.opts.Language.text("Inspect the file alongside the listed evidence.")
		tag = "manual"
	}
	steps = append(steps, ChainStepView{
		Kind: "verdict", Title: b.opts.Language.text("File priority"),
		Detail: verdict,
		Tag:    tag,
	})

	return steps
}

func isLicensingGroup(group string) bool {
	switch group {
	case types.GroupPiracy, types.GroupLicense, types.GroupPremium, types.GroupSubscription, types.GroupTrial, types.GroupBilling:
		return true
	}
	return false
}

func (b *ViewBuilder) hypothesisForCategory(category types.Category) string {
	switch category {
	case types.CategoryDynamicLoad, types.CategoryDexNetworkLoad:
		return b.opts.Language.text("Inspect the source of the additional code and the methods called after loading.")
	case types.CategoryExportedComponent:
		return b.opts.Language.text("Inspect intent filters, caller permissions and externally reachable operations.")
	case types.CategoryManifestInfo, types.CategoryManifestPermission, types.CategoryPrivilegedPermission:
		return b.opts.Language.text("The manifest lists requested permissions. Check grants and call sites.")
	case types.CategoryResource, types.CategoryCustomKeyword:
		return b.opts.Language.text("Locate the code that uses this resource or keyword.")
	case types.CategoryMalware, types.CategoryMalwareCombo, types.CategoryBankingThreat:
		return b.opts.Language.text("Inspect the origin of the embedded code and its callers before assigning a threat family.")
	}
	return b.hypothesisForGroup(types.GetCategoryInfo(category).Group)
}

// hypothesisForGroup states the worst-case interpretation for a category group.
func (b *ViewBuilder) hypothesisForGroup(group string) string {
	switch strings.ToLower(group) {
	case "piracy":
		return b.opts.Language.text("Check whether the string refers to repackaging or a distribution site.")
	case "network":
		return b.opts.Language.text("Inspect the destination, protocol and data passed to the network call.")
	case "premium", "subscription", "trial", "license":
		return b.opts.Language.text("Inspect access checks for paid features and license responses.")
	case "security":
		return b.opts.Language.text("Inspect the operation and its call conditions.")
	case "technical":
		return b.opts.Language.text("Inspect the caller and its arguments.")
	case "obfuscation":
		return b.opts.Language.text("Inspect the deobfuscated code and data.")
	default:
		return b.opts.Language.text("Inspect the operation and its callers.")
	}
}
