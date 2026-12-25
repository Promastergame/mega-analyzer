package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestSecretDialerMediumFindingAppearsBeforeObservations(t *testing.T) {
	result := types.NewAnalysisResult("sample.apk")
	item := finding.FromLegacy(finding.LegacyInput{RuleID: "manifest.secret_dialer_code", Kind: finding.KindMalware,
		Severity: "medium", Title: "Secret dialer code: *#*#7777#*#*", Evidence: "*#*#7777#*#*",
		Location: finding.Location{File: "AndroidManifest.xml", Line: 1936, Class: "app.SecretCodeReceiver"}})
	result.Findings = []finding.Finding{item,
		finding.FromLegacy(finding.LegacyInput{RuleID: "manifest.role_inventory", Kind: finding.KindInventory,
			Severity: "info", Title: "Role inventory", Evidence: "role", Location: finding.Location{File: "AndroidManifest.xml", Line: 3}})}
	view := NewViewBuilder(result, DefaultOptions()).Build()
	risks, observations := splitTypedFindings(view.TypedFindings)
	if len(risks) != 1 || risks[0].RuleID != item.RuleID || risks[0].Severity != "medium" || len(observations) != 1 {
		t.Fatalf("dialer finding routed into observations: risks=%+v observations=%+v", risks, observations)
	}
	var html strings.Builder
	NewHTMLReporter(result).buildFindingExplanations(&html, view.TypedFindings)
	text := html.String()
	card := strings.Index(text, `data-finding-id="`+item.ID+`"`)
	observation := strings.Index(text, `id="finding-observations"`)
	if card < 0 || observation < 0 || card > observation || strings.Count(text, `data-finding-id="`+item.ID+`"`) != 1 || !strings.Contains(text, "AndroidManifest.xml:1936") {
		t.Fatalf("dialer card lost primary-list placement/source: %s", text)
	}
}
