package report

import (
	"encoding/json"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestManifestDeepLinksCompactEscapedInventoryAcrossReports(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	link := types.ManifestDeepLink{Component: `fixture.Main<script>`, Scheme: "vpnbloqueio", Hosts: []string{`example.test<img src=x>`}, PathPrefixes: []string{`/foo|<bar>`}, Browsable: true, Exported: true, Enabled: true, File: "AndroidManifest.xml", Line: 17}
	result.Files["AndroidManifest.xml"] = &types.FileAnalysis{ManifestDeepLinks: []types.ManifestDeepLink{link, link}}
	view := NewViewBuilder(result, DefaultOptions()).Build()
	if len(view.DeepLinks) != 1 || len(view.TypedFindings) != 0 {
		t.Fatalf("inventory duplicated or turned into finding cards: %+v", view.DeepLinks)
	}
	for format, output := range map[string]string{"HTML": NewHTMLReporter(result).BuildHTML(), "Markdown": NewMarkdownReporter(result).BuildMarkdown()} {
		for _, required := range []string{"vpnbloqueio://", "BROWSABLE", "AndroidManifest.xml:17", "&lt;script&gt;", "prefix=/foo"} {
			if !strings.Contains(output, required) {
				t.Errorf("%s omits %q", format, required)
			}
		}
		if strings.Contains(output, "fixture.Main<script>") || strings.Contains(output, "example.test<img src=x>") {
			t.Errorf("%s emitted executable markup", format)
		}
	}
	raw, err := json.Marshal(result.Files["AndroidManifest.xml"])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"manifest_deep_links"`) || !strings.Contains(string(raw), `"vpnbloqueio"`) {
		t.Fatal("raw JSON inventory omitted")
	}
}

func TestManifestDeepLinksEmptySectionOmitted(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	if output := NewHTMLReporter(result).BuildHTML(); strings.Contains(output, `id="deep-links"`) {
		t.Fatal("empty deep links section")
	}
	if output := NewMarkdownReporter(result).BuildMarkdown(); strings.Contains(output, "## Deep links") {
		t.Fatal("empty markdown deep links section")
	}
}
