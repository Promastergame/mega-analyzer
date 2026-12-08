package fpfilter

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestSecretValidationDoesNotTreatKeywordOrPurchaseFieldAsCredential(t *testing.T) {
	classifier := NewClassifier(nil, nil)
	for _, category := range []types.Category{types.CategoryCustomKeyword, types.CategoryPurchaseToken} {
		match := &types.Match{Categorized: types.Categorized{Category: category},
			Pattern: "evaluatejavascript", Text: "Order ID field"}
		got := classifier.Classify(match, "smali/app/Main.smali")
		if strings.Contains(got.SuppressionReason, "secret-like") || len(got.StrongSignals) != 0 {
			t.Fatalf("API/field observation underwent credential validation: %+v", got)
		}
	}
	got := classifier.Classify(&types.Match{Categorized: types.Categorized{Category: types.CategoryHardcodedSecret},
		Text: "your_api_key"}, "smali/app/Main.smali")
	if !strings.Contains(got.SuppressionReason, "secret-like") {
		t.Fatalf("actual lower-case secret category bypassed validation: %+v", got)
	}
}

func TestResolvedUnsafeSDKWebViewSettingSurvivesFilter(t *testing.T) {
	classifier := NewClassifier(nil, nil)
	match := &types.Match{SourceLocation: types.SourceLocation{File: "smali/com/unity3d/ads/Web.smali", Line: 19},
		Categorized: types.Categorized{Category: types.CategoryWebViewFileAccess},
		Pattern:     "setAllowUniversalAccessFromFileURLs(true)", EvidenceType: "smali_ast_dataflow"}
	got := classifier.Classify(match, match.File)
	if got.Verdict != types.VerdictConfirmedSDKRisk {
		t.Fatalf("resolved unsafe SDK setting became boilerplate: %+v", got)
	}
	if out := NewSuppressionEngine(nil).Process([]types.ClassifiedFinding{got}); len(out.ClassifiedFindings) != 1 {
		t.Fatal("confirmed SDK risk was removed by suppression")
	}
	match.Pattern += " [boolean argument not resolvable]"
	got = classifier.Classify(match, match.File)
	if len(got.StrongSignals) != 0 {
		t.Fatalf("unresolved boolean was treated as explicitly enabled: %+v", got)
	}
}
