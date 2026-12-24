package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestApplicationIndicatorCountIncludesRetainedAppObservations(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	result.FPFilterResults = &types.FPFilterOutput{ClassifiedFindings: []types.ClassifiedFinding{
		{Original: &types.Match{}, Verdict: types.VerdictNeedsContext},
		{Original: &types.Match{}, Verdict: types.VerdictObservation},
		{Original: &types.Match{}, Verdict: types.VerdictConfirmedSDKRisk, SDKInfo: &types.SDKInfo{Name: "Unity"}},
	}}
	var output strings.Builder
	russianReporter(result).buildFPFilterSection(&output, HTMLReportView{})
	if !strings.Contains(output.String(), `fp-stat-val">2</div><div class="fp-stat-label">Признаки в приложении`) {
		t.Fatalf("retained application observations counted as zero: %s", output.String())
	}
}
