package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// A neutralized LVL license check and a warez-branded signing certificate
// are direct piracy evidence: they must feed the Piracy verdict (not sit
// in Vulnerabilities), and the LVL typed finding itself is inventory -
// the cracker, not the app, is the adversary.
func TestLVLAndCertEvidenceFeedPiracyVerdict(t *testing.T) {
	result := types.NewAnalysisResult("")
	result.Files = map[string]*types.FileAnalysis{}
	result.Run = &types.RunMetadata{APKSigning: &types.APKSigningInfo{
		Certificates: []types.APKCertificate{{Subject: "CN=5play.ru,O=5play.ru"}},
	}}
	for _, name := range []string{"LicenseValidator", "Policy", "LicenseChecker"} {
		path := "classes.dex!/smali/com/google/android/vending/licensing/" + name + ".smali"
		result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
			Path: path, Line: 11, Severity: types.SeverityCritical,
			Reason: "[dex_lvl_license_bypass] Google LVL license check neutralized (always allow) (" + path + ":11)",
			Stages: []string{"module: sast_rules", "sidecar: mobsf/SAST_RULES.md"},
		})
	}
	p := &Pipeline{result: result}
	p.buildPiracyAnalysis()
	if result.Piracy == nil {
		t.Fatal("LVL/cert evidence produced no Piracy analysis")
	}
	if result.Piracy.Confidence < 0.85 || result.Piracy.Risk != types.RiskCritical {
		t.Fatalf("3x LVL bypass + branded cert must be CRITICAL piracy: conf=%.2f risk=%s findings=%+v",
			result.Piracy.Confidence, result.Piracy.Risk, result.Piracy.Findings)
	}
	foundSite := false
	for _, s := range result.Piracy.Sites {
		if s == "5Play" {
			foundSite = true
		}
	}
	if !foundSite {
		t.Fatalf("certificate site 5Play missing from Piracy sites: %v", result.Piracy.Sites)
	}
	if len(result.Piracy.Findings) != 4 {
		t.Fatalf("expected 3 LVL + 1 cert piracy findings, got %d: %+v", len(result.Piracy.Findings), result.Piracy.Findings)
	}
	for _, f := range result.Piracy.Findings {
		if f.Type == "crack" {
			// Users see Pattern as the flagged marker; it must be the crack
			// description, not the smali path (path lives in File/Line).
			if f.Pattern != "Google LVL license check neutralized (always allow)" || f.Description != f.Pattern {
				t.Fatalf("LVL piracy pattern must be the crack description, got pattern=%q desc=%q", f.Pattern, f.Description)
			}
		}
	}

	// The late-sidecar refresh path rebuilds Piracy without duplication.
	RefreshTypedFindings(result)
	if result.Piracy == nil || len(result.Piracy.Findings) != 4 {
		t.Fatalf("refresh duplicated or lost piracy findings: %+v", result.Piracy)
	}
}

// Raw artifact severities feed the Binary analysis section verbatim, so
// they must be aligned to the typed assessment: demoted inventory
// findings (LVL bypass, [anti-analysis] native strings) lose their raw
// CRITICAL/MEDIUM badges there too.
func TestArtifactSeveritiesAlignWithTypedAssessment(t *testing.T) {
	result := types.NewAnalysisResult("")
	result.Files = map[string]*types.FileAnalysis{}
	result.ArtifactFindings = []types.ArtifactFinding{
		{
			Path: "classes.dex!/smali/com/google/android/vending/licensing/Policy.smali", Line: 1,
			Severity: types.SeverityCritical,
			Reason:   "[dex_lvl_license_bypass] Google LVL license check neutralized (always allow) (Policy.smali:1)",
			Stages:   []string{"module: sast_rules", "sidecar: mobsf/SAST_RULES.md"},
		},
		{
			Path: "lib/arm64-v8a/libil2cpp.so", Severity: types.SeverityMedium,
			Reason: "[anti-analysis] LD_PRELOAD library hijack: matched bytes \"LD_PRELOAD\"",
			Stages: []string{"native-id: str-ld_preload", "native-category: anti-analysis", "native-assessment: capability"},
		},
	}
	RefreshTypedFindings(result)
	for i, artifact := range result.ArtifactFindings {
		if artifact.Severity != types.SeverityInfo {
			t.Fatalf("artifact %d severity must align to typed INFO, got %s (%s)", i, artifact.Severity, artifact.Reason)
		}
	}
}

func TestLVLArtifactIsInventoryNotVulnerability(t *testing.T) {
	artifact := types.ArtifactFinding{
		Path: "classes.dex!/smali/com/google/android/vending/licensing/Policy.smali", Line: 1,
		Severity: types.SeverityCritical,
		Reason:   "[dex_lvl_license_bypass] Google LVL license check neutralized (always allow) (Policy.smali:1)",
		Stages:   []string{"module: sast_rules", "sidecar: mobsf/SAST_RULES.md"},
	}
	item := typedFindingFromArtifact(artifact)
	if item.Kind != finding.KindInventory {
		t.Fatalf("LVL bypass must be inventory (piracy evidence), got kind=%s sev=%s", item.Kind, item.Severity)
	}
}

// A malformed ELF escalated by the extractor (behavior assessment, lib/
// path) is actionable malware-kind evidence; the generic inventory
// assessment keeps plain format failures informational.
func TestELFParseEscalationKinds(t *testing.T) {
	mk := func(assessment string) types.ArtifactFinding {
		return types.ArtifactFinding{
			Path: "lib/arm64-v8a/libRMS.so", Severity: types.SeverityMedium,
			Reason: "[format] ELF parse failed: invalid ELF phentsize '17'",
			Stages: []string{"native-id: elf-parse", "native-category: anti-analysis", "native-assessment: " + assessment},
		}
	}
	if item := typedFindingFromArtifact(mk("behavior")); item.Kind != finding.KindMalware || item.Severity != "medium" {
		t.Fatalf("escalated elf-parse must be medium malware, got kind=%s sev=%s", item.Kind, item.Severity)
	}
	if item := typedFindingFromArtifact(mk("inventory")); item.Kind != finding.KindInventory {
		t.Fatalf("generic elf-parse must stay inventory, got kind=%s sev=%s", item.Kind, item.Severity)
	}
}

// The pipeline first pass can verdict the Pairip bytecode cluster as an
// opaque payload-sharding cluster before the native Pairip artifact is
// attached; the refresh pass reclassifies it, and the stale verdict must
// not survive the merge.
func TestRefreshSupersedesOpaqueClusterWithPairIP(t *testing.T) {
	result := types.NewAnalysisResult("")
	result.Files = map[string]*types.FileAnalysis{}
	result.CodeRecovery = &types.CodeRecoverySummary{}
	for _, name := range []string{"2KTmPZGZPuZZgT01", "CmpoxJCciMtV69ym", "tzAOAy8kcMHwRi1j", "5uLwYF9B2WeibmIZ", "oDScbAbSyRZN8ki7", "Ej1ZPqj0hrebaIq6"} {
		result.CodeRecovery.HighEntropyAssets = append(result.CodeRecovery.HighEntropyAssets, types.HighEntropyAsset{
			Path: "assets/" + name, Size: 2048, SampleBytes: 2048, MinEntropy: 7.9,
		})
	}
	result.ArtifactFindings = []types.ArtifactFinding{
		{Path: "lib/arm64-v8a/libpairipcore.so", Severity: types.SeverityInfo, Reason: "ELF hardening (arm64)"},
	}
	result.Findings = []finding.Finding{finding.FromLegacy(finding.LegacyInput{
		RuleID: "android.asset.opaque_cluster", Kind: finding.KindMalware, Severity: "medium",
		Category: string(types.CategoryMalware), Title: "Opaque high-entropy asset cluster",
		EvidenceType: "asset_entropy_cluster", Evidence: "stale first-pass verdict",
		Location: finding.Location{File: "assets"},
	})}
	RefreshTypedFindings(result)
	pairIP := false
	for _, item := range result.Findings {
		if item.RuleID == "android.asset.opaque_cluster" {
			t.Fatalf("superseded opaque-cluster verdict survived refresh: %+v", item)
		}
		if item.RuleID == "android.asset.pairip_cluster" {
			pairIP = true
			if item.Kind != finding.KindInventory {
				t.Fatalf("pairip cluster must be inventory, got %s", item.Kind)
			}
		}
	}
	if !pairIP {
		t.Fatal("pairip cluster inventory missing after refresh")
	}
}
