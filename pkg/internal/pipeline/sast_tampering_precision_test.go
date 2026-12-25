package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestSASTSignatureTamperingIsModInventory(t *testing.T) {
	for _, rule := range []string{"dex_signature_spoof_proxy", "dex_signature_killer_hooks", "dex_signature_killer_creator", "dex_signature_killer_asset"} {
		item := typedFindingFromArtifact(types.ArtifactFinding{Path: "classes.dex!/smali/com/mrlee/lifeok.smali", Severity: types.SeverityHigh,
			Reason: "[" + rule + "] Signature replacement", Stages: []string{"module: sast_rules"}})
		if item.Kind != finding.KindInventory || item.Severity != "info" || item.Category != string(types.CategoryModDetection) {
			t.Fatalf("%s must stay in Mod/Tampering inventory: %+v", rule, item)
		}
	}
}

func TestSASTHiddenAPIReferenceCannotScoreCachedArtifact(t *testing.T) {
	item := typedFindingFromArtifact(types.ArtifactFinding{Path: "classes.dex!/smali/com/mrlee/lifeok$j.smali", Severity: types.SeverityHigh,
		Reason: "[dex_hidden_api_bypass] Hidden API restriction bypass", Stages: []string{"module: sast_rules"}})
	if item.Kind != finding.KindInventory || item.Severity != "info" {
		t.Fatalf("generic hidden API reference must remain inventory: %+v", item)
	}
	independent := typedFindingFromArtifact(types.ArtifactFinding{Path: "smali/app/Bad.smali", Severity: types.SeverityHigh,
		Reason: "[android_insecure_ssl] Trusts all server certificates", Stages: []string{"module: sast_rules"}})
	if independent.Kind != finding.KindVulnerability || independent.Severity != "high" {
		t.Fatalf("independent security evidence was reduced: %+v", independent)
	}
}
