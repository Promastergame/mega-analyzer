package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const nativeADBTestManifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app.example"><uses-permission android:name="android.permission.WRITE_SECURE_SETTINGS"/><application/></manifest>`

func nativeADBTestResult(container, abi, target string) *types.AnalysisResult {
	r := types.NewAnalysisResult("")
	prefix := ""
	if container != "" {
		prefix = container + "!/"
	}
	manifest := prefix + "AndroidManifest.xml"
	r.Files[manifest] = &types.FileAnalysis{Path: manifest, XMLData: &types.XMLAnalysis{ManifestSource: nativeADBTestManifest}}
	file := prefix + "lib/" + abi + "/libcontrol.so"
	r.MachineCodeReports = []types.MachineCodeReport{
		{Target: prefix + "lib/" + abi + "/libspake2.so", Format: "elf"},
		{Target: file, Format: "elf", Findings: []types.MachineCodeFinding{{RuleID: "native." + nativeADBGrantID,
			EvidenceItems: []finding.Evidence{
				finding.NewEvidence("native_context_string", ".rodata file offset 0x100", "shell:pm grant "+target+" android.permission.WRITE_SECURE_SETTINGS", finding.Location{File: file}),
				finding.NewEvidence("native_context_string", ".rodata file offset 0x200", "adb pairing_auth aes-128-gcm key", finding.Location{File: file}),
			}}}},
	}
	return r
}

func TestNativeADBGrantScopesManifestComponentAndCommand(t *testing.T) {
	for _, container := range []string{"", "assets/stage.apk", "assets/outer.apk!/assets/inner.apk"} {
		t.Run(container, func(t *testing.T) {
			r := nativeADBTestResult(container, "arm64-v8a", "%s")
			items := androidNativeADBGrantFindings(r)
			if len(items) != 1 || items[0].RuleID != "native.wireless_adb_self_grant" || items[0].Kind != finding.KindMalware || items[0].Severity != "high" {
				t.Fatalf("correlation missing: %+v", items)
			}
			if len(items[0].Evidence) < 4 || len(items[0].Locations) != 3 || items[0].Explanation == nil || items[0].Explanation.Status != "heuristic" {
				t.Fatalf("supporting evidence or limitations lost: %+v", items[0])
			}
		})
	}
	for _, tc := range []struct {
		name string
		edit func(*types.AnalysisResult)
	}{
		{"no_spake", func(r *types.AnalysisResult) { r.MachineCodeReports = r.MachineCodeReports[1:] }},
		{"spake_other_abi", func(r *types.AnalysisResult) { r.MachineCodeReports[0].Target = "lib/x86/libspake2.so" }},
		{"spake_other_apk", func(r *types.AnalysisResult) {
			r.MachineCodeReports[0].Target = "assets/other.apk!/lib/arm64-v8a/libspake2.so"
		}},
		{"spake_parse_error", func(r *types.AnalysisResult) { r.MachineCodeReports[0].Verdict = "parse-error" }},
		{"spake_not_elf", func(r *types.AnalysisResult) { r.MachineCodeReports[0].Format = "pe" }},
		{"no_native_pairing_witness", func(r *types.AnalysisResult) { r.MachineCodeReports[1].Findings[0].RuleID = "native.jni-surface" }},
		{"permission_other_apk", func(r *types.AnalysisResult) {
			r.Files["assets/other.apk!/AndroidManifest.xml"] = r.Files["AndroidManifest.xml"]
			delete(r.Files, "AndroidManifest.xml")
		}},
		{"no_requested_permission", func(r *types.AnalysisResult) {
			r.Files["AndroidManifest.xml"].XMLData.ManifestSource = strings.ReplaceAll(nativeADBTestManifest, "WRITE_SECURE_SETTINGS", "INTERNET")
		}},
		{"truncated_manifest", func(r *types.AnalysisResult) { r.Files["AndroidManifest.xml"].XMLData.ManifestSourceTruncated = true }},
		{"grant_other_app", func(r *types.AnalysisResult) {
			r.MachineCodeReports[1].Findings[0].EvidenceItems[0].Snippet = "shell:pm grant other.example android.permission.WRITE_SECURE_SETTINGS"
		}},
		{"grant_wrong_permission", func(r *types.AnalysisResult) {
			r.MachineCodeReports[1].Findings[0].EvidenceItems[0].Snippet = "shell:pm grant app.example android.permission.WRITE_SETTINGS"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := nativeADBTestResult("", "arm64-v8a", "%s")
			tc.edit(r)
			if got := androidNativeADBGrantFindings(r); len(got) != 0 {
				t.Fatalf("unrelated signals correlated: %+v", got)
			}
		})
	}
}

func TestNativeADBGrantArtifactAndReportRoutesAgree(t *testing.T) {
	r := nativeADBTestResult("", "arm64-v8a", "app.example")
	report := r.MachineCodeReports[1]
	r.ArtifactFindings = []types.ArtifactFinding{
		{Path: r.MachineCodeReports[0].Target, Stages: []string{"native-id: spake2-component"}},
		{Path: report.Target, Stages: []string{"native-id: " + nativeADBGrantID}, Evidence: report.Findings[0].EvidenceItems},
	}
	if got := androidNativeADBGrantFindings(r); len(got) != 1 {
		t.Fatalf("duplicate extractor/report evidence created duplicate finding: %+v", got)
	}
	r.MachineCodeReports = nil
	if got := androidNativeADBGrantFindings(r); len(got) != 1 {
		t.Fatalf("extractor-only APK scan lost correlation: %+v", got)
	}
}

func TestNativeThreatArtifactsKeepHeuristicSeverity(t *testing.T) {
	for _, tc := range []struct{ id, severity, category string }{{"elf_trailing_overlay", "medium", "capability"}, {"c2_rat_profile", "high", "malware"}} {
		severity := types.SeverityMedium
		if tc.severity == "high" {
			severity = types.SeverityHigh
		}
		artifact := types.ArtifactFinding{Path: "lib/arm64-v8a/a.so", Severity: severity, Title: tc.id,
			Stages: []string{"native-id: " + tc.id, "native-assessment: capability", "native-category: " + tc.category}}
		item := typedFindingFromArtifact(artifact)
		if item.RuleID != "native."+tc.id || item.Kind != finding.KindMalware || item.Severity != tc.severity {
			t.Fatalf("native threat became inventory or vulnerability: %+v", item)
		}
	}
}
