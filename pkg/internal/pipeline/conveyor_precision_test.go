package pipeline

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/fpfilter"
	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

func TestConveyorPrivateSample(t *testing.T) {
	path := os.Getenv("MEGA_CONVEYOR_APK")
	if path == "" {
		t.Skip("optional private APK regression")
	}
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	foundManifest, foundDecoy := false, false
	var assessedFiles []*types.FileAnalysis
	for _, entry := range z.File {
		if entry.Name == "AndroidManifest.xml" {
			r, err := entry.Open()
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(io.LimitReader(r, 4<<20))
			r.Close()
			if err != nil {
				t.Fatal(err)
			}
			ctx := newTestContext("AndroidManifest.xml", data, types.FileTypeXML)
			analysis := &types.FileAnalysis{Path: ctx.Path}
			NewConveyorManifestDetector().Detect(ctx, analysis)
			assessedFiles = append(assessedFiles, analysis)
			for _, rule := range []string{"android.manifest.leanback_only_launcher", "android.manifest.account_authenticator", "android.manifest.conveyor_service_process"} {
				matched := false
				for _, m := range analysis.Matches {
					if m.Metadata["rule_id"] == rule {
						matched = true
						item := typedFindingFromMatch(m, "")
						if item.Severity != "medium" || item.Kind != finding.KindMalware || len(item.Evidence) < 3 {
							t.Fatalf("lost sample context: %+v", item)
						}
						t.Logf("%s: %s, %d original witnesses", rule, item.Severity, len(item.Evidence))
					}
				}
				if !matched {
					t.Fatalf("missing sample rule %s", rule)
				}
			}
			foundManifest = true
			continue
		}
		if !strings.HasSuffix(entry.Name, ".dex") || strings.Contains(entry.Name, "/") {
			continue
		}
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(r, 32<<20))
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		err = apkloader.WalkDEXClassIRBytes(context.Background(), data, func(name, ir string) error {
			if strings.Contains(ir, "Provider missing in decoy mode") {
				analysis := runDecoyProvider(t, ir, true)
				assessedFiles = append(assessedFiles, analysis)
				if len(analysis.Matches) != 1 {
					t.Fatalf("expected one decoy rule: %+v", analysis.Matches)
				}
				item := typedFindingFromMatch(analysis.Matches[0], "")
				if item.RuleID != decoyProviderRule || item.Severity != "medium" || item.Kind != finding.KindMalware || len(item.Evidence) != 2 || !strings.Contains(item.Evidence[1].Snippet, "NoOpProvider") {
					t.Fatalf("lost decoy semantics: %+v", item)
				}
				foundDecoy = true
				t.Logf("%s: %s in %s with complete provider fallback evidence", item.RuleID, item.Severity, name)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !foundManifest || !foundDecoy {
		t.Fatalf("fixture missing required private sample witnesses: manifest=%t decoy=%t", foundManifest, foundDecoy)
	}
	assertConveyorFPFilterSurvival(t, assessedFiles)
}

func TestConveyorRulesHaveDistinctIdentitiesAndContextualSeverities(t *testing.T) {
	analysis := runConveyor(t, mamontManifest)
	want := map[string]string{"android.manifest.leanback_only_launcher": "medium", "android.manifest.conveyor_service_process": "high", "android.manifest.account_authenticator": "medium"}
	for _, m := range analysis.Matches {
		item := typedFindingFromMatch(m, "")
		severity, ok := want[item.RuleID]
		if !ok || item.Severity != severity || item.Kind != finding.KindMalware || item.Title == "malware" || len(item.Evidence) < 3 {
			t.Fatalf("signal fell back to shared legacy rule or lost witnesses: %+v", item)
		}
	}
}

func TestConveyorAssessedFindingsSurviveFPFilter(t *testing.T) {
	manifest := runConveyor(t, mamontManifest)
	decoy := runDecoyProvider(t, decoyProviderFixture, true)
	assertConveyorFPFilterSurvival(t, []*types.FileAnalysis{manifest, decoy})
	for _, m := range runConveyor(t, strings.Replace(benignManifest, "</application>", `<service android:name=".Authenticator"><intent-filter><action android:name="android.accounts.AccountAuthenticator"/></intent-filter></service></application>`, 1)).Matches {
		if m.Score != 0 || m.Severity != types.SeverityInfo || m.Metadata["finding_kind"] != "inventory" || m.Category != types.CategoryManifestInfo {
			t.Fatalf("inventory score was raised to bypass suppression: %+v", m)
		}
	}
}

func assertConveyorFPFilterSurvival(t *testing.T, files []*types.FileAnalysis) {
	t.Helper()
	classifier := fpfilter.NewClassifier(nil, nil)
	var classified []types.ClassifiedFinding
	for _, file := range files {
		for i := range file.Matches {
			classified = append(classified, classifier.Classify(&file.Matches[i], file.Path))
		}
	}
	out := fpfilter.NewSuppressionEngine(nil).Process(fpfilter.NewVerdictRefiner().Refine(classified))
	if len(out.ClassifiedFindings) != len(classified) {
		for _, rejected := range out.SuppressedFindings {
			t.Errorf("assessed rule suppressed: %s base=%v final=%v verdict=%s reason=%s", rejected.Original.Metadata["rule_id"], rejected.OriginalScore, rejected.FinalScore, rejected.Verdict, rejected.SuppressionReason)
		}
	}
	seen := make(map[string]bool)
	for _, retained := range out.ClassifiedFindings {
		item := typedFindingFromMatch(*retained.Original, "")
		seen[item.RuleID] = true
		if item.Kind != finding.KindMalware || item.Severity != "medium" && item.Severity != "high" || len(item.Evidence) == 0 {
			t.Fatalf("FP filter lost assessed semantics: %+v", item)
		}
	}
	if len(seen) != 4 {
		t.Fatalf("FP filter retained %d distinct assessed rules, want 4", len(seen))
	}
	result := types.NewAnalysisResult("fixture.apk")
	for _, file := range files {
		result.Files[file.Path] = file
	}
	p := &Pipeline{result: result, config: &config.Config{FPFilter: config.FPFilterConfig{Enabled: true, MinScore: .55}}}
	p.runFPFilter()
	p.buildTypedFindings()
	seen = make(map[string]bool)
	for _, item := range result.Findings {
		if item.Kind == finding.KindMalware && (item.Severity == "medium" || item.Severity == "high") {
			seen[item.RuleID] = true
		}
	}
	if len(seen) != 4 {
		t.Fatalf("pipeline FP filter and typed rebuild retained %d rules, want 4: %+v", len(seen), result.Findings)
	}
}

func TestConveyorBenignControlsStayInventory(t *testing.T) {
	const tv = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example.tv"><application><activity android:name=".Main"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LEANBACK_LAUNCHER"/></intent-filter></activity>%s</application></manifest>`
	const auth = `<service android:name=".Authenticator" android:permission="android.permission.BIND_ACCOUNT_AUTHENTICATOR"><intent-filter><action android:name="android.accounts.AccountAuthenticator"/></intent-filter></service>`
	for name, xml := range map[string]string{
		"tv":            strings.ReplaceAll(tv, "%s", ""),
		"tv_account":    strings.ReplaceAll(tv, "%s", auth),
		"account":       strings.Replace(benignManifest, "</application>", auth+"</application>", 1),
		"process_alone": strings.Replace(benignManifest, `android:process=":sync"`, `android:process=":net_Svc_12345678"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			analysis := runConveyor(t, xml)
			if len(analysis.Matches) == 0 {
				t.Fatal("benign capability observation was lost")
			}
			for _, m := range analysis.Matches {
				item := typedFindingFromMatch(m, "")
				if item.Kind != finding.KindInventory || item.Severity != "info" || strings.HasPrefix(item.RuleID, "legacy.") || m.Category != types.CategoryManifestInfo || item.Category != string(types.CategoryManifestInfo) {
					t.Fatalf("bare capability became malware: %+v", item)
				}
			}
		})
	}
	alias := strings.Replace(mamontManifest, "</application>", `<activity-alias android:name=".Phone" android:targetActivity="com.salacazi.dowarojani.activities.MedequwewotutemoActivity_b721"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity-alias></application>`, 1)
	for _, m := range runConveyor(t, alias).Matches {
		if m.Metadata["rule_id"] == "android.manifest.leanback_only_launcher" {
			t.Fatal("phone launcher alias ignored")
		}
	}
	lookalike := strings.Replace(benignManifest, `android:process=":sync"`, `android:process=":net_Sync_12345678"`, 1)
	if got := runConveyor(t, lookalike); len(got.Matches) != 0 {
		t.Fatal("unrelated process shape matched exact builder template")
	}
}

func TestConveyorTVFilterCategoryMatchesInventory(t *testing.T) {
	const tv = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example.tv"><uses-feature android:name="android.software.leanback" android:required="true"/><application><activity android:name=".Main"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LEANBACK_LAUNCHER"/></intent-filter></activity></application></manifest>`
	assertTVConveyorInventory(t, runConveyor(t, tv))
}

func TestConveyorPrivateCineTVFilterCategory(t *testing.T) {
	path := os.Getenv("MEGA_CINE_TV_APK")
	if path == "" {
		t.Skip("set MEGA_CINE_TV_APK for optional private TV regression")
	}
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	for _, entry := range z.File {
		if entry.Name != "AndroidManifest.xml" {
			continue
		}
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(r, 4<<20))
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		ctx := newTestContext("AndroidManifest.xml", data, types.FileTypeXML)
		file := &types.FileAnalysis{Path: ctx.Path}
		NewConveyorManifestDetector().Detect(ctx, file)
		assertTVConveyorInventory(t, file)
		return
	}
	t.Fatal("APK has no canonical manifest")
}

func assertTVConveyorInventory(t *testing.T, file *types.FileAnalysis) {
	t.Helper()
	found := false
	for _, m := range file.Matches {
		if m.Metadata["rule_id"] != "android.manifest.leanback_only_launcher" {
			continue
		}
		found = true
		item := typedFindingFromMatch(m, "")
		if item.Kind != finding.KindInventory || item.Severity != "info" || item.Category != string(types.CategoryManifestInfo) || m.Category != types.CategoryManifestInfo || m.Score != 0 {
			t.Fatalf("TV declaration has inconsistent semantics: %+v / %+v", m, item)
		}
	}
	if !found {
		t.Fatal("TV-only declaration observation missing")
	}
	result := types.NewAnalysisResult("cine.apk")
	result.Files[file.Path] = file
	p := &Pipeline{result: result, config: &config.Config{FPFilter: config.FPFilterConfig{Enabled: true, MinScore: .55}}}
	p.runFPFilter()
	if result.FPFilterResults.Stats.Observations == 0 || len(result.FPFilterResults.SuppressedFindings) == 0 {
		t.Fatal("expected inventory observation in filter log")
	}
	for _, cf := range result.FPFilterResults.SuppressedFindings {
		if cf.Verdict != types.VerdictObservation || cf.Original.Category != types.CategoryManifestInfo {
			t.Fatalf("TV filter record still labeled malware: %+v", cf)
		}
	}
	var html strings.Builder
	if err := report.NewHTMLReporter(result).GenerateStream(&html); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html.String(), `fp-log-cat">malware`) || !strings.Contains(html.String(), `fp-log-cat">`+string(types.CategoryManifestInfo)) {
		t.Fatal("rendered TV filter category disagrees with inventory finding")
	}
}

const decoyProviderFixture = `.class public Lapp/Factory;
.super Landroid/app/AppComponentFactory;
.method public instantiateProvider(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/content/ContentProvider;
    .locals 2
    :start
    invoke-super {p0, p1, p2}, Landroid/app/AppComponentFactory;->instantiateProvider(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/content/ContentProvider;
    move-result-object v0
    :end
    return-object v0
    :missing
    const-string v0, "Provider missing in decoy mode: "
    new-instance v0, Lapp/Factory$NoOpProvider;
    invoke-direct {v0}, Lapp/Factory$NoOpProvider;-><init>()V
    return-object v0
    .catch Ljava/lang/ClassNotFoundException; {:start .. :end} :missing
.end method
`

func runDecoyProvider(t *testing.T, content string, app bool) *types.FileAnalysis {
	t.Helper()
	ctx := newTestContext("smali/app/Factory.smali", []byte(content), types.FileTypeSmali)
	ctx.IsAppCode = app
	ctx.Class, _ = parser.NewSmaliParser(content).Parse()
	file := &types.FileAnalysis{Path: ctx.Path, IsAppCode: app, SmaliClass: ctx.Class, Matches: []types.Match{{Categorized: types.Categorized{Category: types.CategoryMalware}, Pattern: "Decoy-mode hidden application loader"}}}
	NewDecoyProviderDetector().Detect(ctx, file)
	return file
}

func TestDecoyProviderRequiresSameMethodFallback(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		app, risky    bool
	}{
		{"provider_fallback", decoyProviderFixture, true, true},
		{"literal_only", strings.ReplaceAll(`.class public Lapp/Log;\n.super Ljava/lang/Object;\n.method public log()V\n const-string v0, "Provider missing in decoy mode: "\n return-void\n.end method`, `\n`, "\n"), true, false},
		{"without_missing_handler", strings.Replace(decoyProviderFixture, ".catch Ljava/lang/ClassNotFoundException;", ".catch Ljava/lang/Exception;", 1), true, false},
		{"without_stub", strings.ReplaceAll(decoyProviderFixture, "NoOpProvider", "ActualProvider"), true, false},
		{"sdk_ownership", decoyProviderFixture, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := runDecoyProvider(t, tc.content, tc.app)
			if len(file.Matches) != 1 {
				t.Fatalf("old legacy marker duplicated new rule: %+v", file.Matches)
			}
			item := typedFindingFromMatch(file.Matches[0], "")
			if item.RuleID != decoyProviderRule || item.Title == "malware" || len(item.Evidence) == 0 {
				t.Fatalf("unstable identity or lost evidence: %+v", item)
			}
			if tc.risky {
				if item.Severity != "medium" || item.Kind != finding.KindMalware || len(item.Evidence) != 2 {
					t.Fatalf("same-method decoy evidence was diluted: %+v", item)
				}
			} else if item.Severity != "info" || item.Kind != finding.KindInventory {
				t.Fatalf("literal/cross-method/SDK context became malware: %+v", item)
			}
		})
	}
}
