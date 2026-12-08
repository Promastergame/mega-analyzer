package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestPlainBriefRendersSMSBomberAndMediaLoaderSummaries(t *testing.T) {
	t.Run("sms_bomber", func(t *testing.T) {
		r := types.NewAnalysisResult("157.apk")
		evCatalog := finding.NewEvidence("sms_request_templates", "Packaged HTTP request definitions", "3 SMS request templates across 3 distinct hostnames", finding.Location{File: "assets/services.json", Line: 10})
		evCatalog.Count = 3
		evUI := finding.NewEvidence("phone_attack_ui", "Operator controls", "Атака на этот номер уже запущена", finding.Location{File: "res/values/strings.xml", Line: 25})
		r.Findings = append(r.Findings, finding.Finding{
			ID:       "sms-1",
			Kind:     finding.KindInventory,
			Category: "network",
			RuleID:   finding.RuleSMSRequestCatalog,
			Title:    "SMS flooding tool indicators",
			Evidence: []finding.Evidence{evCatalog, evUI},
			Explanation: &finding.Explanation{
				Status: "needs_context",
			},
		})
		r.RiskProfile = rating.ComputeResultProfile(r)
		view := NewViewBuilder(r, russianOptions()).Build()
		if view.PlainBrief.Headline != "Похоже на SMS-бомбер" {
			t.Fatalf("unexpected headline: %q", view.PlainBrief.Headline)
		}
		if len(view.PlainBrief.Sources) != 2 {
			t.Fatalf("expected 2 sources, got %d", len(view.PlainBrief.Sources))
		}
		html := russianReporter(r).BuildHTML()
		if !strings.Contains(html, "class=\"plain-brief\"") || !strings.Contains(html, "Похоже на SMS-бомбер") {
			t.Fatal("HTML report missing plain-brief section")
		}
		md := NewMarkdownRenderer(russianOptions()).Render(view)
		if !strings.Contains(md, "## Похоже на SMS-бомбер") {
			t.Fatal("Markdown report missing plain-brief heading")
		}
	})

	t.Run("media_loader", func(t *testing.T) {
		r := types.NewAnalysisResult("virus.apk")
		evTarget := finding.NewEvidence("loader_target", "Literal class name", "com.example.Payload", finding.Location{File: "smali/com/a/Loader.smali", Line: 42})
		evClass := finding.NewEvidence("recovered_class", "Class definition", "com.example.Payload", finding.Location{File: "recovered_code/payload.dex#code/com/example/Payload.smali"})
		evShards := finding.NewEvidence("media_shards", "Media fragments", "3 fragments", finding.Location{File: "assets/0.mp4"})
		evShards.Count = 3
		evRecv := finding.NewEvidence("manifest_receiver_capability", "Receiver", "SMS_RECEIVED", finding.Location{File: "AndroidManifest.xml", Line: 12})
		r.Findings = append(r.Findings,
			finding.Finding{
				ID:       "media-1",
				Kind:     finding.KindInventory,
				Category: "dynamic_load",
				RuleID:   finding.RuleMediaLoaderTarget,
				Title:    "Loader target inside media fragments",
				Evidence: []finding.Evidence{evTarget, evClass, evShards},
				Explanation: &finding.Explanation{
					Status: "needs_context",
				},
			},
			finding.Finding{
				ID:       "recv-1",
				Kind:     finding.KindInventory,
				Category: "manifest",
				RuleID:   "manifest.sms_boot_receiver_declarations",
				Title:    "SMS and boot receivers",
				Evidence: []finding.Evidence{evRecv},
			},
		)
		r.RiskProfile = rating.ComputeResultProfile(r)
		view := NewViewBuilder(r, russianOptions()).Build()
		if view.PlainBrief.Headline != "Исполняемый код в медиафайлах" {
			t.Fatalf("unexpected headline: %q", view.PlainBrief.Headline)
		}
		if !strings.Contains(view.PlainBrief.Meaning, "3 фрагмента") || !strings.Contains(view.PlainBrief.Meaning, "com.example.Payload") {
			t.Fatal("brief must cite the recovered fragment count and class")
		}
		if len(view.PlainBrief.Sources) != 4 {
			t.Fatalf("expected 4 sources, got %d", len(view.PlainBrief.Sources))
		}
	})
}
