package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/manifestaudit"
	"mega-analyzer/pkg/internal/types"
)

func (d *VulnManifestDetector) bridgeDefaultSMSRole(report *manifestaudit.Report, supp *manifestBridgeSupplements, ctx *FileDetectContext, analysis *types.FileAnalysis) {
	for _, issue := range report.Issues {
		if issue.ID != "manifest.default_sms_app_role" {
			continue
		}
		match := newMatch(types.CategoryManifestCapability, analysis.Path, supp.componentLine(ctx, issue.Component), issue.Description, issue.Title, false)
		match.Severity, match.Score = types.SeverityInfo, 0
		match.Confidence, match.EvidenceType = "high", "manifest_sms_role_contract"
		match.Metadata = map[string]string{"rule_id": issue.ID, "finding_kind": "inventory", "title": issue.Title,
			"grant_status": "not_established", "role": "android.app.role.SMS", "component_contract": issue.Payload}
		if strings.Contains(issue.Payload, "Declared android:enabled=false:") {
			match.Metadata["disabled_components"] = strings.TrimSpace(strings.SplitN(issue.Payload, "Declared android:enabled=false:", 2)[1])
		}
		if strings.Contains(issue.Description, "current role eligibility is not established") {
			match.Metadata["eligibility_status"] = "requires_component_enablement"
		} else {
			match.Metadata["eligibility_status"] = "enabled_manifest_contract"
		}
		match.Explanation = &finding.Explanation{Status: "observation", Summary: issue.Description,
			Conditions:  strings.Split(issue.Payload, "\n"),
			Limitations: []string{"Static role declarations do not establish current enabled state, user approval, runtime SMS delivery, handler behavior or malicious intent."},
			NextChecks:  []string{"Review component enablement, the SMS and MMS handlers, role request flow and any message forwarding or upload destinations."}}
		analysis.Matches = append(analysis.Matches, match)
	}
}
