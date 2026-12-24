package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestCapabilityHotspotUsesDistinctCapabilitiesForTies(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	bean, mob := "JBean.smali", "MobInfo.smali"
	for _, path := range []string{bean, mob} {
		r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true}
		// Repetition cannot make a file more informative than another kind of API.
		for line := 1; line <= 20; line++ {
			r.Findings = append(r.Findings, finding.FromLegacy(finding.LegacyInput{RuleID: "keyword.device", Kind: finding.KindInventory,
				Category: string(types.CategoryCustomKeyword), Title: "Custom keyword [device]", Location: finding.Location{File: path, Line: line}}))
		}
	}
	r.Findings = append(r.Findings, finding.FromLegacy(finding.LegacyInput{RuleID: "recon_installed_packages", Kind: finding.KindInventory,
		Category: string(types.CategoryInstalledAppsObservation), Location: finding.Location{File: mob, Line: 50}}))
	prioritizeCanonicalHotspots(r)
	if len(r.Hotspots) != 2 || r.Hotspots[0].Path != mob || r.Hotspots[0].Score != 13 || r.Hotspots[1].Score != 13 {
		t.Fatalf("different capabilities lost deterministic priority to raw repetition: %+v", r.Hotspots)
	}
	hs := r.Hotspots[0]
	if len(hs.Categories) != 2 || hs.Categories[0] != types.CategoryDeviceIdentifierObservation || hs.Categories[1] != types.CategoryInstalledAppsObservation {
		t.Fatalf("capability labels retained a raw privacy key or lost the device API: %+v", hs.Categories)
	}
	reasons := strings.Join(hs.Reasons, " ")
	if !strings.Contains(reasons, "Device identifier") || !strings.Contains(reasons, "Installed-package enumeration") {
		t.Fatalf("hotspot reason describes only one of its capabilities: %s", reasons)
	}
	prioritizeCanonicalHotspots(r)
	if r.Hotspots[0].Path != mob || len(r.Hotspots[0].Categories) != 2 || r.Hotspots[0].Score != 13 {
		t.Fatal("repeated finalization inflated or reordered independent capability review")
	}
}

func TestCapabilityHotspotDoesNotAttributeEnumerationToPermissionLocation(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	manifest, code := "AndroidManifest.xml", "MobInfo.smali"
	for _, path := range []string{manifest, code} {
		r.Files[path] = &types.FileAnalysis{Path: path}
	}
	item := finding.FromLegacy(finding.LegacyInput{RuleID: "recon_installed_packages", Kind: finding.KindInventory,
		Category: string(types.CategoryInstalledAppsObservation), Location: finding.Location{File: code, Line: 20}})
	item.Locations = append(item.Locations, finding.Location{File: manifest, Line: 5})
	item.Evidence = []finding.Evidence{
		finding.NewEvidence("rule_api_call", "Enumeration invoke", "getInstalledPackages", finding.Location{File: code, Line: 20}),
		finding.NewEvidence("rule_permission", "Network declaration", "INTERNET", finding.Location{File: manifest, Line: 5}),
	}
	r.Findings = []finding.Finding{item}
	prioritizeCanonicalHotspots(r)
	if len(r.Hotspots) != 1 || r.Hotspots[0].Path != code {
		t.Fatalf("permission support location became the enumeration implementation: %+v", r.Hotspots)
	}
}

func TestPostCandidateDoesNotAssignDeviceCapabilityToNetworkContext(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	for _, path := range []string{"Source.smali", "HttpTool.smali", "Main.smali"} {
		r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true}
	}
	item := finding.FromLegacy(finding.LegacyInput{RuleID: "privacy.device_identifier_http_post_candidate", Kind: finding.KindInventory,
		Category: string(types.CategoryDeviceIdentifierObservation), Location: finding.Location{File: "Source.smali", Line: 20}})
	item.Locations = append(item.Locations, finding.Location{File: "HttpTool.smali", Line: 50}, finding.Location{File: "Main.smali", Line: 10})
	r.Findings = []finding.Finding{item}
	prioritizeCanonicalHotspots(r)
	if len(r.Hotspots) != 0 {
		t.Fatalf("candidate's context acquired identifier capability priority: %+v", r.Hotspots)
	}
}

func TestRecoveredMediaReviewRequiresValidatedSourceAndScannedCode(t *testing.T) {
	const hash = "0123456789abcdef"
	media := "assets/files/a-md/10634.mp4"
	for _, scanned := range []bool{false, true} {
		r := types.NewAnalysisResult("fixture.apk")
		r.Files[media] = &types.FileAnalysis{Path: media, Matches: []types.Match{{Categorized: types.Categorized{Category: types.CategoryMediaAnomaly}}}}
		r.Files["Device.smali"] = &types.FileAnalysis{Path: "Device.smali"}
		r.Findings = []finding.Finding{
			finding.FromLegacy(finding.LegacyInput{RuleID: "media.structural", Kind: finding.KindInventory, Category: string(types.CategoryMediaAnomaly), Location: finding.Location{File: media}}),
			finding.FromLegacy(finding.LegacyInput{RuleID: "keyword.device", Kind: finding.KindInventory, Category: string(types.CategoryDeviceIdentifierObservation), Location: finding.Location{File: "Device.smali"}}),
			finding.FromLegacy(finding.LegacyInput{RuleID: "defect.low", Kind: finding.KindVulnerability, Severity: "low", Location: finding.Location{File: "Defect.smali"}}),
		}
		r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{{Kind: "dex", SHA256: hash,
			Status: "verified", SourceProofKind: "static_code_reconstruction", Metadata: map[string]string{
				"source_path": "assets/files/a-md/[numeric-shards:283.mp4,10634.mp4]!/classes.dex"}}}}
		if scanned {
			path := "recovered_code/" + hash + ".dex#code/app/Payload.smali"
			r.Files[path] = &types.FileAnalysis{Path: path, Hash: hash, SmaliClass: &types.SmaliClass{Name: "app.Payload"}}
		}
		before := rating.ComputeResultProfile(r)
		prioritizeCanonicalHotspots(r)
		if r.Hotspots[0].Path != "Defect.smali" || r.Hotspots[0].Score != 15 {
			t.Fatalf("source-linked inventory outranked a real actionable defect: %+v", r.Hotspots)
		}
		wantPosition, wantScore := 2, 11.0
		if scanned {
			wantPosition, wantScore = 1, 14.5
		}
		hs := r.Hotspots[wantPosition]
		if hs.Path != media || hs.Score != wantScore || hs.ActionableCount != 0 {
			t.Fatalf("scanned=%v: media source proof priority wrong: %+v", scanned, r.Hotspots)
		}
		if scanned && !strings.Contains(strings.Join(hs.Reasons, " "), "fragment rather than an independently extractable archive") {
			t.Fatal("reconstructed media shard was presented as a standalone ZIP")
		}
		if after := rating.ComputeResultProfile(r); after.OverallScore != before.OverallScore {
			t.Fatal("source review priority changed global risk")
		}
	}
}

func TestCapabilityHotspotIncludesEnumerationWithoutDensityPromotion(t *testing.T) {
	loader, info, digest := "Loader.smali", "MobInfo.smali", "SecurityTool.smali"
	r := types.NewAnalysisResult("fixture.apk")
	for _, path := range []string{loader, info, digest} {
		r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true}
	}
	r.Hotspots = []types.Hotspot{{Path: loader, Score: 20}, {Path: digest, Score: 15}}
	r.Findings = []finding.Finding{
		finding.FromLegacy(finding.LegacyInput{RuleID: "loader.chain", Kind: finding.KindMalware, Severity: "high", Location: finding.Location{File: loader}}),
		finding.FromLegacy(finding.LegacyInput{RuleID: "privacy_installed_apps_scan", Kind: finding.KindInventory, Category: string(types.CategoryPrivacy), Severity: "info", Location: finding.Location{File: info}}),
		finding.FromLegacy(finding.LegacyInput{RuleID: "digest.observation", Kind: finding.KindInventory, Category: string(types.CategoryDigestObservation), Severity: "info", Location: finding.Location{File: digest}}),
	}
	before := rating.ComputeResultProfile(r)
	prioritizeCanonicalHotspots(r)
	if len(r.Hotspots) != 2 || r.Hotspots[0].Path != loader || r.Hotspots[1].Path != info {
		t.Fatalf("concrete capability omitted or routine digest crowded it out: %+v", r.Hotspots)
	}
	if r.Hotspots[1].ActionableCount != 0 || r.Hotspots[1].Score >= hotspotSeverityPriority("low") {
		t.Fatal("inventory was promoted to actionable severity")
	}
	if after := rating.ComputeResultProfile(r); after.OverallScore != before.OverallScore {
		t.Fatal("review entry point changed the global risk")
	}
	prioritizeCanonicalHotspots(r)
	if len(r.Hotspots) != 2 || r.Hotspots[1].Path != info || r.Hotspots[1].Score != 13 {
		t.Fatalf("repeated finalization changed observation priority: %+v", r.Hotspots)
	}
}

func TestRepeatedDeviceReferencesCannotOutrankActionableLowFinding(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.Files["Device.smali"] = &types.FileAnalysis{Path: "Device.smali", IsAppCode: true}
	for i := 0; i < 50; i++ {
		r.Findings = append(r.Findings, finding.FromLegacy(finding.LegacyInput{RuleID: "keyword.device", Kind: finding.KindInventory,
			Category: string(types.CategoryCustomKeyword), Title: "Custom keyword [device]", Location: finding.Location{File: "Device.smali", Line: i + 1}}))
	}
	r.Findings = append(r.Findings, finding.FromLegacy(finding.LegacyInput{RuleID: "defect.low", Kind: finding.KindVulnerability, Severity: "low", Location: finding.Location{File: "Defect.smali"}}))
	prioritizeCanonicalHotspots(r)
	if len(r.Hotspots) != 2 || r.Hotspots[0].Path != "Defect.smali" || r.Hotspots[1].Score != 13 || r.Hotspots[1].Categories[0] != types.CategoryDeviceIdentifierObservation {
		t.Fatalf("reference count inflated capability priority: %+v", r.Hotspots)
	}
}
