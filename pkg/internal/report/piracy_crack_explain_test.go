package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

// Crack-type piracy findings carry a behavior description, not a marker
// string: "Why flagged" must quote the crack, not a smali path.
func TestPiracyCrackWhyFlaggedUsesDescription(t *testing.T) {
	result := types.NewAnalysisResult("app.apk")
	result.Piracy = &types.PiracyAnalysis{
		Confidence: 1.0,
		Risk:       types.RiskCritical,
		Findings: []types.PiracyFinding{
			{
				Type: "crack", Source: "sast_rules:dex_lvl_license_bypass",
				Pattern:     "Google LVL license check neutralized (always allow)",
				Description: "Google LVL license check neutralized (always allow)",
				Confidence:  0.95,
				SourceLocation: types.SourceLocation{
					File: "classes.dex!/smali/com/google/android/vending/licensing/Policy.smali", Line: 1,
				},
			},
			{
				Type: "site", Source: "apk_signing_certificate",
				Pattern: "5play.ru", Description: "Signing certificate subject names known piracy site",
				Confidence: 0.9, SiteName: "5Play", SiteDomain: "5play.ru",
				SourceLocation: types.SourceLocation{File: "APK signing certificate"},
			},
		},
		Sites: []string{"5Play"},
	}
	html := NewHTMLReporter(result).BuildHTML()
	if !strings.Contains(html, "Why flagged: Google LVL license check neutralized (always allow).") {
		t.Fatal("crack Why-flagged must quote the crack description")
	}
	// Exactly one card (the site finding) may use the marker-string
	// template; the crack card must not.
	if n := strings.Count(html, "is a known piracy/repack marker"); n != 1 {
		t.Fatalf("marker-string template must appear once (site card only), got %d", n)
	}
}
