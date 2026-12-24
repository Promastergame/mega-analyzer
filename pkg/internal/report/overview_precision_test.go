package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestMalwareOverviewHasItsOwnSeverityAndEvidence(t *testing.T) {
	const backup = "Application data backup is not scoped"
	const firebase = "Firebase Realtime Database URL exposed"
	const heuristic = "Weak string encryption heuristic"
	for _, tc := range []struct {
		name, severity, headline string
	}{
		{"weak", "low", "Low-confidence malware heuristics"},
		{"medium_malware", "medium", "Malware indicators detected"},
		{"vulnerabilities_only", "", "Partial code coverage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult("fixture.xapk")
			r.AppPackage = "com.amiroid.a2048"
			r.DataFlowStats.SliceLimitReached = true
			r.DataFlowStats.SlicesTruncated = 5
			add := func(kind finding.Kind, rule, title, severity, path string) {
				r.Findings = append(r.Findings, finding.FromLegacy(finding.LegacyInput{Kind: kind, RuleID: rule, Severity: severity, Title: title,
					Location: finding.Location{File: path, Line: 1}, EvidenceType: "source", Evidence: title}))
			}
			add(finding.KindVulnerability, "app_allow_backup", backup, "medium", "AndroidManifest.xml")
			add(finding.KindVulnerability, "secret_firebase_db_url", firebase, "high", "res/values/strings.xml")
			if tc.severity != "" {
				add(finding.KindMalware, "apkid.obfuscator.dexguard_strcrypt", heuristic, tc.severity, "classes.dex")
			}
			v := NewViewBuilder(r, DefaultOptions()).Build()
			if v.PlainBrief.Headline != tc.headline || !v.RiskSummary.Inconclusive {
				t.Fatalf("headline/coverage: %+v / %+v", v.PlainBrief, v.RiskSummary)
			}
			if tc.severity != "" && (len(v.PlainBrief.Sources) != 1 || v.PlainBrief.Sources[0].Detail != heuristic) {
				t.Fatalf("borrowed or missing malware evidence: %+v", v.PlainBrief.Sources)
			}
			md := NewMarkdownRenderer(DefaultOptions()).Render(v)
			if !strings.Contains(md, "INCONCLUSIVE") || !strings.Contains(md, backup) || !strings.Contains(md, firebase) {
				t.Fatal("coverage or vulnerability details disappeared from Markdown")
			}
		})
	}
}

func TestPartialIndexingDoesNotClaimThatPathsWereTraced(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.DataFlowStats = types.DataFlowStats{SliceTimeLimitReached: true, SliceTimeLimitPhase: "indexing", LimitReached: true}
	r.RiskProfile = rating.ComputeResultProfile(r)
	v := NewViewBuilder(r, DefaultOptions()).Build()
	if !v.RiskSummary.Inconclusive || !strings.Contains(v.RiskSummary.InconclusiveReason, "before path tracing began") || strings.Contains(v.RiskSummary.InconclusiveReason, "paths were truncated") {
		t.Fatalf("incorrect coverage note: %+v", v.RiskSummary)
	}
}

func TestMalwareOverviewScoreThreshold(t *testing.T) {
	for _, tc := range []struct {
		score    int
		headline string
	}{{29, "Low-confidence malware heuristics"}, {30, "Malware indicators detected"}} {
		v := ReportView{Suspicion: SuspicionBreakdown{Profile: &rating.RiskProfile{Scores: &rating.DomainScores{Malware: tc.score}}}}
		if got := buildPlainBrief(v, "en"); got.Headline != tc.headline || len(got.Sources) != 0 {
			t.Fatalf("score %d: %+v", tc.score, got)
		}
	}
}

func TestCapabilityMatrixFiltersSDKAndRequiresIndependentAppEvidence(t *testing.T) {
	const app = "classes.dex!/smali/com/example/app/One.smali"
	const other = "classes.dex!/smali/com/example/app/Two.smali"
	for _, tc := range []struct {
		name  string
		items []finding.Finding
		want  [3]bool
	}{
		{"information", []finding.Finding{capabilityFixture("dropper_dex_loading", "info", app), capabilityFixture("perm_foreground_service", "info", "AndroidManifest.xml"), capabilityFixture("apkid.anti_vm.build_fingerprint", "info", "classes.dex")}, [3]bool{}},
		{"SDK", []finding.Finding{capabilityFixture("dropper_dex_loading", "medium", `classes.dex!/smali_classes2\com\google\android\gms\Fixture.smali`), capabilityFixture("foreground_service", "high", "smali/androidx/core/Service.smali", "AndroidManifest.xml"), capabilityFixture("anti_debug", "medium", "smali/com/google/firebase/Fixture.smali")}, [3]bool{}},
		{"single low", []finding.Finding{capabilityFixture("anti_vm", "low", app)}, [3]bool{}},
		{"duplicate rule", []finding.Finding{capabilityFixture("legacy.anti_vm.a", "low", app), capabilityFixture("legacy.anti_vm.b", "low", other)}, [3]bool{}},
		{"same witness", []finding.Finding{capabilityFixture("anti_vm", "low", app), capabilityFixture("anti_debug", "low", app)}, [3]bool{}},
		{"independent app code", []finding.Finding{capabilityFixture("anti_vm", "low", app), capabilityFixture("anti_debug", "low", other)}, [3]bool{false, false, true}},
		{"medium app and mixed scope", []finding.Finding{capabilityFixture("dropper_dex_loading", "medium", app), capabilityFixture("boot_completed", "medium", "smali/androidx/core/Service.smali", other), capabilityFixture("anti_debug", "high", other)}, [3]bool{true, true, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult("fixture.apk")
			r.AppPackage = "com.example.app"
			r.Findings = tc.items
			stage := buildStaticIntelligence(r, nil).Stages[0]
			if got := [3]bool{len(stage.Capabilities[0]) > 0, len(stage.Capabilities[1]) > 0, len(stage.Capabilities[4]) > 0}; got != tc.want {
				t.Fatalf("got %v want %v: %+v", got, tc.want, stage.Capabilities)
			}
		})
	}
}

func capabilityFixture(rule, severity string, paths ...string) finding.Finding {
	item := finding.Finding{RuleID: rule, Severity: severity, Kind: finding.KindInventory}
	for _, path := range paths {
		item.Locations = append(item.Locations, finding.Location{File: path, Line: 7})
	}
	return item
}

func TestPENamespaceAppearsInContextReferencesNotIOC(t *testing.T) {
	const schema = "schemas.microsoft.com"
	r := binaryOnlyResult()
	r.MachineCodeReports[0].ContextReferences = []string{"http://schemas.microsoft.com/windows/2003/08/windows-sqm"}
	v := NewViewBuilder(r, DefaultOptions()).Build()
	if hasIOC(v.Intelligence.IOCs, "domain", schema) || !hasIOC(v.Intelligence.References, "domain", schema) {
		t.Fatalf("namespace classification: %+v", v.Intelligence)
	}
	if html := NewHTMLReporter(r).BuildHTML(); !strings.Contains(html, "<title>Binary analysis report - sample.exe</title>") {
		t.Fatal("standalone PE tab title is not binary-specific")
	}
	r.Files["sample.exe"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{{URL: "https://schemas.microsoft.com:8443/api/collect?value=sample"}}}
	v = NewViewBuilder(r, DefaultOptions()).Build()
	if !hasIOC(v.Intelligence.IOCs, "domain", schema) {
		t.Fatal("independent endpoint was hidden by namespace context")
	}
}
