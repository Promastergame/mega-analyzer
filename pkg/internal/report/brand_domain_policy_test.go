package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestBrandHintPolicyPreservesNetworkInventory(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Files["Config.smali"] = &types.FileAnalysis{RecoveredStrings: []string{
		"https://app.microssoft.co.uk/api",
		"https://microssoft.github.io/api",
		"https://app.microssoft.city.kawasaki.jp/api",
		"https://tenant.onmicrosoft.com/api",
	}}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(items) != 4 {
		t.Fatalf("domain policy removed network evidence: %+v", items)
	}
	for _, item := range items {
		lookalike := strings.Contains(item.Role, "Possible lookalike")
		if want := item.Value == "app.microssoft.co.uk"; lookalike != want {
			t.Errorf("%s: role=%q, want lookalike=%v", item.Value, item.Role, want)
		}
	}
}
