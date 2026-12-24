package analyzer

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestPackageCategoryOverlapDoesNotBecomeProtectionOrCallChain(t *testing.T) {
	files := map[string]*types.FileAnalysis{
		"smali/app/util/SecurityTool.smali": {IsAppCode: true, Matches: []types.Match{{Categorized: types.Categorized{Category: types.CategoryWeakCrypto}}}},
		"smali/app/util/MobInfo.smali":      {IsAppCode: true, Matches: []types.Match{{Categorized: types.Categorized{Category: types.CategoryCustomKeyword}}}},
	}
	correlations := NewCorrelationFinder(files).findProtectionChains()
	if len(correlations) == 0 {
		t.Fatal("structural review context disappeared")
	}
	for _, correlation := range correlations {
		if correlation.Type != types.CorrelationSamePackage || strings.Contains(correlation.Description, "Protection chain") || !strings.Contains(correlation.Description, "does not establish a call chain") {
			t.Fatalf("shared package/categories invented protection or a call edge: %+v", correlation)
		}
	}
}

func TestClassNameTextDoesNotEstablishCallOrDataFlow(t *testing.T) {
	files := map[string]*types.FileAnalysis{
		"smali/app/Source.smali": {IsAppCode: true, Matches: []types.Match{{Text: `const-string v0, "Target"`, Categorized: types.Categorized{Category: types.CategoryCustomKeyword}}}},
		"smali/app/Target.smali": {IsAppCode: true, Matches: []types.Match{{Categorized: types.Categorized{Category: types.CategoryCustomKeyword}}}},
	}
	correlations := NewCorrelationFinder(files).findCrossReferences()
	if len(correlations) != 1 {
		t.Fatalf("text reference disappeared instead of retaining its limited meaning: %+v", correlations)
	}
	c := correlations[0]
	if c.Type != types.CorrelationSimilarPattern || !strings.Contains(c.Description, "call edges and data flow are not established") {
		t.Fatalf("class-name string invented a source-to-sink or call path: %+v", c)
	}
}

func TestShortNamesAndResourceXMLDoNotBecomeTextReferences(t *testing.T) {
	match := types.Match{Categorized: types.Categorized{Category: types.CategoryCustomKeyword}}
	files := map[string]*types.FileAnalysis{
		"res/drawable/admob_close_button.xml": {IsAppCode: true, Matches: []types.Match{{Text: `<path android:pathData="M12,2a10,10 0 1,1 0,20 a10,10 0 1,1 -10,-20"/>`, Categorized: match.Categorized}}},
		"res/layout/admob_empty_layout.xml":   {IsAppCode: true, Matches: []types.Match{{Text: `<vector android:pathData="M16,18L26,28,36,18"/>`, Categorized: match.Categorized}}},
		"smali/x1/a.smali":                    {IsAppCode: true},
		"smali/x1/b.smali":                    {IsAppCode: true},
		"smali/com/example/Target.smali":      {IsAppCode: true},
	}
	if correlations := NewCorrelationFinder(files).findCrossReferences(); len(correlations) != 0 {
		t.Fatalf("SVG pathData letters became class references: %+v", correlations)
	}

	// A qualified reference from a layout still counts.
	files["res/layout/admob_empty_layout.xml"] = &types.FileAnalysis{
		IsAppCode: true,
		Matches:   []types.Match{{Text: `android:name="Lx1/a;"`, Categorized: match.Categorized}},
	}
	if correlations := NewCorrelationFinder(files).findCrossReferences(); len(correlations) != 1 {
		t.Fatalf("qualified layout reference disappeared: %+v", correlations)
	}
}
