package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

const rootProfileFixture = `.class public Lapp/Profile;
.super Ljava/lang/Object;
.method public collect()V
    .locals 8
    new-instance v0, Ljava/util/HashMap;
    invoke-direct {v0}, Ljava/util/HashMap;-><init>()V
    const-string v1, "deviceID"
    const-string v2, "fixture-device"
    invoke-interface {v0, v1, v2}, Ljava/util/Map;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;
    const-string v1, "modelName"
    const-string v2, "fixture-model"
    invoke-interface {v0, v1, v2}, Ljava/util/Map;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;
    const-string v1, "androidV"
    const-string v2, "fixture-version"
    invoke-interface {v0, v1, v2}, Ljava/util/Map;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;
    invoke-static {}, Lapp/DeviceInfoUtil;->isRooted()Z
    move-result v2
    invoke-static {v2}, Ljava/lang/Boolean;->valueOf(Z)Ljava/lang/Boolean;
    move-result-object v3
    move-object v4, v3
    const-string v1, "isRooted"
    invoke-interface {v0, v1, v4}, Ljava/util/Map;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;
    invoke-virtual {v5, v0}, Lcom/google/firebase/database/DatabaseReference;->setValue(Ljava/lang/Object;)Lcom/google/android/gms/tasks/Task;
    return-void
.end method`

func rootProfileResult(t *testing.T, source string) *types.AnalysisResult {
	t.Helper()
	class, err := parser.NewSmaliParser(source).Parse()
	if err != nil {
		t.Fatal(err)
	}
	r := types.NewAnalysisResult("")
	lines := strings.Split(source, "\n")
	for i := range class.Methods {
		method := &class.Methods[i]
		method.Body = lines[method.LineStart-1 : method.LineEnd]
	}
	r.Files["Profile.smali"] = &types.FileAnalysis{Path: "Profile.smali", IsAppCode: true, SmaliClass: class}
	return r
}

func TestRootResultStoredInDeviceMapIsProfiling(t *testing.T) {
	r := rootProfileResult(t, rootProfileFixture)
	match := types.Match{SourceLocation: types.SourceLocation{File: "Profile.smali", Line: 16}, Categorized: types.Categorized{Category: types.CategoryRootBypass}, MethodName: "collect", Severity: types.SeverityHigh, IsCritical: true, Pattern: "isRooted"}
	r.Files["Profile.smali"].Matches = []types.Match{match}
	normalizeRootProfilingMatches(r.Files["Profile.smali"])
	if raw := r.Files["Profile.smali"].Matches[0]; raw.Category != types.CategoryDeviceIdentifierObservation || raw.Score != 0 || raw.IsCritical || raw.Severity != types.SeverityInfo {
		t.Fatalf("raw root-check weight survived profiling calibration: %+v", raw)
	}
	(&Pipeline{result: r}).buildTypedFindings()
	var found bool
	for _, item := range r.Findings {
		if item.RuleID != rootProfilingRule {
			if item.Category == string(types.CategoryRootBypass) || item.Category == string(types.CategoryRootDetection) {
				t.Fatalf("profile result retained root-evasion/defect label: %+v", item)
			}
			continue
		}
		found = true
		if item.Kind != finding.KindInventory || item.Severity != "info" || len(item.Evidence) != 2 || !strings.Contains(item.Description, "device profiling") || item.Explanation == nil {
			t.Fatalf("root-profile evidence lost: %+v", item)
		}
		if !strings.Contains(item.Explanation.Limitations[0], "transmission") {
			t.Fatalf("co-present Firebase call became proved transmission: %+v", item)
		}
	}
	if !found {
		t.Fatal("root status profile was not reported")
	}
	if score := rating.ComputeResultProfile(r).OverallScore; score != 0 {
		t.Fatalf("root status collection inflated risk: %d", score)
	}
	before := len(r.Findings)
	RefreshTypedFindings(r)
	RefreshTypedFindings(r)
	if len(r.Findings) != before {
		t.Fatalf("refresh resurrected root label or duplicated profiling: before %d, after %d", before, len(r.Findings))
	}
}

func TestRootMapCoPresenceDoesNotHideConditionalOrUnlinkedUses(t *testing.T) {
	for _, tc := range []struct{ name, old, replacement string }{
		{"branch_on_root", "    move-result v2", "    move-result v2\n    if-eqz v2, :continue\n    :continue"},
		{"overwrite_result", "    move-object v4, v3", "    const/4 v4, 0x0"},
		{"unrelated_map", "invoke-interface {v0, v1, v4}", "invoke-interface {v6, v1, v4}"},
		{"root_value_other_use", "    move-object v4, v3", "    move-object v4, v3\n    invoke-static {v4}, Lapp/Gate;->enforce(Ljava/lang/Object;)V"},
		{"wrong_key", `const-string v1, "isRooted"`, `const-string v1, "ordinaryField"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := rootProfileResult(t, strings.Replace(rootProfileFixture, tc.old, tc.replacement, 1))
			legacy := finding.FromLegacy(finding.LegacyInput{RuleID: "legacy.root_detection", Kind: finding.KindHardening, Category: string(types.CategoryRootDetection), Title: "Root detection", Severity: "medium", Location: finding.Location{File: "Profile.smali", Method: "collect"}})
			items := normalizeRootProfilingFindings(r, []finding.Finding{legacy})
			if len(items) != 1 || items[0].RuleID != legacy.RuleID || items[0].Kind != finding.KindHardening {
				t.Fatalf("unproved map flow hid independent root check: %+v", items)
			}
		})
	}
}

func TestRootProfileMethodWitnessHandlesPunctuationOnlyInstruction(t *testing.T) {
	method := &types.SmaliMethod{Body: []string{",,,"}}
	if _, ok := rootProfileMethodWitness("Profile.smali", "Lapp/Profile;", method); ok {
		t.Fatal("punctuation-only malformed instruction unexpectedly formed a profiling witness")
	}
}

func TestRootProfileDoesNotHideRootCheckInAnotherMethod(t *testing.T) {
	r := rootProfileResult(t, rootProfileFixture)
	legacy := finding.FromLegacy(finding.LegacyInput{RuleID: "legacy.root_detection", Kind: finding.KindHardening, Category: string(types.CategoryRootDetection), Title: "Root detection", Severity: "medium", Location: finding.Location{File: "Profile.smali", Method: "checkBeforeLaunch"}})
	items := normalizeRootProfilingFindings(r, []finding.Finding{legacy})
	if len(items) != 2 || items[0].RuleID != legacy.RuleID {
		t.Fatalf("unrelated method's root gate was downgraded: %+v", items)
	}
}

func TestRootProfileSurvivesFullPipelineWithoutRootEvasionWeight(t *testing.T) {
	root := t.TempDir()
	for rel, content := range map[string]string{
		"AndroidManifest.xml": `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application android:label="Device profile"/></manifest>`,
		"Profile.smali":       rootProfileFixture,
	} {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := leanPipelineConfig(t)
	cfg.FPFilter.Enabled = true
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	var profiled bool
	for _, item := range r.Findings {
		if item.RuleID == rootProfilingRule {
			profiled = true
			if item.Kind != finding.KindInventory || item.Severity != "info" {
				t.Fatalf("profile field acquired evasion risk: %+v", item)
			}
		}
		if item.Category == string(types.CategoryRootBypass) || item.Category == string(types.CategoryRootDetection) {
			t.Fatalf("caller retained root-evasion classification: %+v", item)
		}
	}
	if !profiled {
		t.Fatalf("profiling source lost after full scan/filter: %+v", r.Files)
	}
	if r.MatchesByCategory[types.CategoryRootBypass] != 0 || r.MatchesByCategory[types.CategoryRootDetection] != 0 {
		t.Fatalf("profile caller inflated root-check counters: %+v", r.MatchesByCategory)
	}
}
