package report

import (
	"encoding/json"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
	"strings"
	"testing"
	"time"
)

func TestStaticIntelligenceStagesIOCAndExports(t *testing.T) {
	r := types.NewAnalysisResult("")
	r.AppPackage = "com.outer.app"
	r.Timestamp = time.Unix(1796000000, 0)
	r.Run = &types.RunMetadata{ArtifactSHA256: strings.Repeat("a", 64), APKSigning: &types.APKSigningInfo{Certificates: []types.APKCertificate{{SHA256: strings.Repeat("b", 64)}}}, LureAssets: []types.AssetDigest{{Path: "assets/gp.png", SHA256: strings.Repeat("c", 64), Size: 26366}}, APKArchive: &types.APKArchiveInfo{LeadingSlashEntries: 1}}
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{{Kind: "apk", Depth: 1, SHA256: strings.Repeat("d", 64), Metadata: map[string]string{"source_path": "assets/payload"}}, {Kind: "dex", Depth: 2, SHA256: strings.Repeat("e", 64), Metadata: map[string]string{"parent_sha256": strings.Repeat("d", 64), "source_path": "assets/payload!/classes.dex"}}, {Kind: "elf", Depth: 2, SHA256: strings.Repeat("f", 64), Metadata: map[string]string{"parent_sha256": strings.Repeat("d", 64), "source_path": "assets/payload!/lib/arm64-v8a/libstage.so"}}}}
	r.Files = map[string]*types.FileAnalysis{"assets/payload!/AndroidManifest.xml": {XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="com.stage.two"/>`}}, "stage/Repo.smali": {IsAppCode: true, Matches: []types.Match{{Pattern: "https://news.google.com/path", Text: "WebView lure"}}}}
	v := buildStaticIntelligence(r, []NetworkIndicatorView{{Value: "news.google.com", Kind: "domain", Role: "Decoy / Lure Target", File: "stage/Repo.smali"}, {Value: "nexus-panel.in", Kind: "domain", Role: "C2 / Exfil candidate", File: "stage/Repo.smali"}})
	if len(v.Stages) != 2 || v.Stages[1].Package != "com.stage.two" || v.Stages[1].Parent != "outer" {
		t.Fatalf("stage lineage: %+v", v.Stages)
	}
	if !hasIOC(v.IOCs, "certificate-sha256", strings.Repeat("b", 64)) || !hasIOC(v.IOCs, "domain", "nexus-panel.in") {
		t.Fatalf("missing indicator: %+v", v.IOCs)
	}
	if !hasIOC(v.IOCs, "sha256", strings.Repeat("a", 64)) || !hasIOC(v.IOCs, "sha256", strings.Repeat("d", 64)) {
		t.Fatalf("outer and nested APK hashes should remain actionable IOCs: %+v", v.IOCs)
	}
	if hasIOC(v.IOCs, "sha256", strings.Repeat("e", 64)) || hasIOC(v.IOCs, "sha256", strings.Repeat("f", 64)) {
		t.Fatalf("recovered code hashes should stay in Recovered code, not the IOC summary: %+v", v.IOCs)
	}
	files := intelligenceExports(v, r.Timestamp)
	for _, name := range []string{"IOC.json", "IOC.csv", "IOC.stix.json", "DRAFT.yar", "FINGERPRINT.json"} {
		if files[name] == "" {
			t.Fatalf("empty export %s", name)
		}
	}
	if !strings.Contains(files["IOC.stix.json"], "observed-data") || !strings.Contains(files["DRAFT.yar"], strings.Repeat("a", 64)) {
		t.Fatal("exports lack STIX observation or SHA-256 YARA condition")
	}
	if !strings.Contains(iocCSV(StaticIntelligenceView{IOCs: []IOC{{Type: "test", Value: "=1+1"}}}), "'=1+1") {
		t.Fatal("CSV formula hardening missing")
	}
	if v.Fingerprint.SHA256 == "" {
		t.Fatal("missing structural fingerprint")
	}
}

func TestCapabilityMatrixRequiresSpecificCollectionEvidence(t *testing.T) {
	r := types.NewAnalysisResult("")
	for _, tc := range []struct {
		name, rule, source          string
		notification, accessibility bool
	}{
		{"posting_permission", "legacy.notification_permission", "android.permission.POST_NOTIFICATIONS", false, false},
		{"notification_mislabeled_as_accessibility", "legacy.accessibility_capability.123", "Landroid/service/notification/NotificationListenerService;", true, false},
		{"notification_binding", "manifest.permission", "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE", true, false},
		{"accessibility_service", "legacy.accessibility_capability.456", "Landroid/accessibilityservice/AccessibilityService;", false, true},
		{"accessibility_category_only", "legacy.accessibility_capability.789", "recovered embedded DEX", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			labels := capabilityLabelsForFinding(r, finding.Finding{RuleID: tc.rule, Evidence: []finding.Evidence{{Snippet: tc.source}}})
			joined := strings.Join(labels[2], "|")
			if strings.Contains(joined, "Notification access") != tc.notification || strings.Contains(joined, "Accessibility access") != tc.accessibility {
				t.Fatalf("incorrect capabilities: %v", labels)
			}
		})
	}
}

func TestCapabilityMatrixDoesNotLeakStagePermissionToOuter(t *testing.T) {
	r := types.NewAnalysisResult("")
	path := "assets/payload!/AndroidManifest.xml"
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{{Kind: "apk", SHA256: "stagehash", Metadata: map[string]string{"source_path": "assets/payload"}}}}
	r.Files[path] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="stage.app"/>`}}
	r.Findings = []finding.Finding{{RuleID: "permission_combo", Severity: "medium", Locations: []finding.Location{{File: "AndroidManifest.xml"}, {File: path}}, Evidence: []finding.Evidence{
		{Snippet: "android.permission.POST_NOTIFICATIONS", Location: finding.Location{File: "AndroidManifest.xml"}},
		{Snippet: "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE", Location: finding.Location{File: path}},
	}}}
	v := buildStaticIntelligence(r, nil)
	if strings.Contains(strings.Join(v.Stages[0].Capabilities[2], "|"), "Notification access") {
		t.Fatal("payload listener leaked into outer capability matrix")
	}
	if !strings.Contains(strings.Join(v.Stages[1].Capabilities[2], "|"), "Notification access") {
		t.Fatal("payload listener was lost")
	}
}

func TestCampaignFingerprintIgnoresArtifactSizeWithoutMatchingHash(t *testing.T) {
	r := types.NewAnalysisResult("")
	r.Run = &types.RunMetadata{LureAssets: []types.AssetDigest{{Path: "assets/a.png", SHA256: strings.Repeat("a", 64), Size: 26366}}}
	a := buildCampaignFingerprint(r)
	r.Run.LureAssets[0].Path = "assets/b.png"
	b := buildCampaignFingerprint(r)
	if a.SHA256 != b.SHA256 {
		t.Fatal("asset rename changed content fingerprint")
	}
	r.Run.LureAssets[0].SHA256 = strings.Repeat("b", 64)
	c := buildCampaignFingerprint(r)
	if c.SHA256 == a.SHA256 {
		t.Fatal("size-only coincidence incorrectly matched")
	}
}

func TestCampaignFingerprintHTMLCapsAssetHashesButKeepsJSONComplete(t *testing.T) {
	features := make([]string, 15)
	for i := range features {
		features[i] = "asset:hash-" + strings.Repeat(string(rune('a'+i)), 8)
	}
	features = append(features, "sdk:firebase")
	v := StaticIntelligenceView{
		Stages: []StageView{{ID: "app"}},
		Fingerprint: CampaignFingerprint{
			SHA256:   "campaign-hash",
			Features: features,
		},
	}

	var html strings.Builder
	NewHTMLReporter(types.NewAnalysisResult("")).buildIntelligence(&html, v)
	page := html.String()
	visible := strings.SplitN(page, `<script type="application/json" id="intel-export-data">`, 2)[0]
	if got := strings.Count(visible, `<li><code>asset:`); got != 10 {
		t.Fatalf("visible asset hash count = %d, want 10", got)
	}
	if !strings.Contains(visible, "5 additional asset hashes omitted") || !strings.Contains(visible, "sdk:firebase") {
		t.Fatalf("omission summary or non-asset fingerprint feature missing: %s", visible)
	}

	var exported StaticIntelligenceView
	if err := json.Unmarshal([]byte(intelligenceExports(v, time.Time{})["IOC.json"]), &exported); err != nil {
		t.Fatal(err)
	}
	if len(exported.Fingerprint.Features) != 16 || exported.Fingerprint.Features[14] != features[14] {
		t.Fatalf("JSON export was truncated: got %d features", len(exported.Fingerprint.Features))
	}
}

func hasIOC(items []IOC, kind, value string) bool {
	for _, x := range items {
		if x.Type == kind && x.Value == value {
			return true
		}
	}
	return false
}
