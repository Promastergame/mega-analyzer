package report

import (
	"encoding/json"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestBuiltinDeviceReferencesRemainVisibleWithoutReclassifyingUserKeywords(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	path := "MobInfo.smali"
	for i, spec := range []struct{ source, tag, pattern string }{
		{"builtin_default", "device", "getDeviceId"},
		{"builtin_default", "device", "getSubscriberId"},
		{"user", "device", "my-device-keyword"},
		{"builtin_default", "other", "unrelated-word"},
	} {
		if r.Files[path] == nil {
			r.Files[path] = &types.FileAnalysis{Path: path, Type: types.FileTypeSmali, IsAppCode: true}
		}
		r.Files[path].Matches = append(r.Files[path].Matches, types.Match{
			Categorized: types.Categorized{Category: types.CategoryCustomKeyword},
			File:        path, Line: i + 1, Pattern: spec.pattern,
			Metadata: map[string]string{"keyword_source": spec.source, "keyword_tag": spec.tag},
		})
	}
	before, err := json.Marshal(r.Files)
	if err != nil {
		t.Fatal(err)
	}
	view := NewViewBuilder(r, russianOptions()).BuildHTMLView(DefaultHTMLOptions())
	if len(view.Matches) != 4 {
		t.Fatalf("raw reference table lost user or built-in evidence: %d rows", len(view.Matches))
	}
	for _, row := range view.Matches {
		if row.Line <= 2 {
			if row.CategoryKey != string(types.CategoryDeviceIdentifierObservation) || row.Group != types.GroupDevice || row.Category != "Device identifier API references" {
				t.Fatalf("device reference was omitted or shown as a security incident: %+v", row)
			}
		} else if row.CategoryKey != string(types.CategoryCustomKeyword) {
			t.Fatalf("unrelated/user keyword was reclassified by its tag: %+v", row)
		}
	}
	counts := VisibleCategoryCounts(r)
	if len(counts) != 1 || counts[types.CategoryDeviceIdentifierObservation] != 2 {
		t.Fatalf("visible category counts lost the two device references: %+v", counts)
	}
	if len(view.Report.Detections.Groups) != 1 {
		t.Fatalf("device references did not define one technical group: %+v", view.Report.Detections.Groups)
	}
	group := view.Report.Detections.Groups[0]
	if group.Group != types.GroupDevice || group.Count != 2 || len(group.Items) != 2 {
		t.Fatalf("technical group disagrees with reference counts: %+v", group)
	}
	var tree strings.Builder
	russianReporter(r).buildPatternHierarchy(&tree, view)
	if !strings.Contains(tree.String(), `class="ptree-leaf-cat">Доступ к идентификаторам устройства</span>`) ||
		!strings.Contains(tree.String(), `class="ptree-branch-count">(совпадений: 2)</span>`) {
		t.Fatal("pattern tree omitted the neutral device capability or changed its raw-reference count")
	}
	after, err := json.Marshal(r.Files)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("presentation rewrote the canonical keyword observations")
	}
}

func TestOverviewUsesCanonicalTypedRiskAndPreservesLimits(t *testing.T) {
	for _, incomplete := range []bool{false, true} {
		t.Run(map[bool]string{false: "complete", true: "inconclusive"}[incomplete], func(t *testing.T) {
			r := types.NewAnalysisResult("fixture.apk")
			r.Findings = []finding.Finding{finding.FromLegacy(finding.LegacyInput{
				RuleID: "fixture.loader", Kind: finding.KindMalware, Category: "malware", Severity: "high",
				Title: "Executable payload loading", Location: finding.Location{File: "Loader.smali", Line: 12},
			})}
			r.DataFlowStats.SliceLimitReached = incomplete
			view := NewViewBuilder(r, russianOptions()).BuildHTMLView(DefaultHTMLOptions())
			if view.Report.Suspicion.Profile == nil || view.Report.Summary.RiskLabel != "HIGH" || view.Report.Suspicion.Score != 70 {
				t.Fatalf("fixture did not establish the canonical HIGH/70 profile: %+v", view.Report.Suspicion)
			}
			reporter := russianReporter(r)
			var overview strings.Builder
			reporter.buildHeroSection(&overview, view)
			if !strings.Contains(overview.String(), `Уязвимости`) ||
				!strings.Contains(overview.String(), `Вредоносный код`) ||
				!strings.Contains(overview.String(), `<strong>70<small> / 100`) {
				t.Fatal("overview disagrees with the canonical HIGH/70 result")
			}
			if strings.Contains(overview.String(), "Предварительная оценка") != incomplete {
				t.Fatal("overview lost or invented an analysis limitation")
			}
		})
	}
}
