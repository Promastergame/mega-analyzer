package main

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/manifestaudit"
	"mega-analyzer/pkg/internal/types"
)

func TestManifestRoleSidecarSuppressionOnlyWhenNativeRoleExists(t *testing.T) {
	role := manifestaudit.Issue{ID: "manifest.default_sms_app_role"}
	result := &types.AnalysisResult{Findings: []finding.Finding{{RuleID: role.ID, Kind: finding.KindInventory}}}
	if !manifestRoleCoveredByNative(result, role) || !manifestRoleCoveredByNative(moduleResultView(result), role) {
		t.Fatal("sidecar duplicated the native role contract or lost it in module view")
	}
	for _, tc := range []struct {
		name   string
		result *types.AnalysisResult
		issue  manifestaudit.Issue
	}{
		{"nil result", nil, role},
		{"missing role", &types.AnalysisResult{}, role},
		{"other rule", &types.AnalysisResult{Findings: []finding.Finding{{RuleID: "manifest.sms_boot_receiver_declarations"}}}, role},
		{"different issue", result, manifestaudit.Issue{ID: "app_debuggable"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if manifestRoleCoveredByNative(tc.result, tc.issue) {
				t.Fatal("suppressed a sidecar issue without the same native rule")
			}
		})
	}
}
