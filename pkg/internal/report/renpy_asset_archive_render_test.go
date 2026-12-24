package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

// A classified Ren'Py private.mp3 archive is labelled in Recovered code in
// both renderers without an incomplete-recovery warning.
func TestKnownRenPyAssetArchiveRenderedWithoutIncompleteWarning(t *testing.T) {
	summary := &types.CodeRecoverySummary{
		Status: "analyzed",
		KnownAssetArchives: []types.KnownAssetArchive{{
			Path: "assets/private.mp3", Format: "tar", Size: 20 << 20, Entries: 42, RenPy: true,
			Evidence: []string{"org.renpy.android runtime classes present"},
		}},
	}
	var html strings.Builder
	NewHTMLReporter(nil).WithMarkdownOptions(DefaultOptions()).buildCodeRecovery(&html, summary, nil)
	md := NewMarkdownRenderer(DefaultOptions()).Render(ReportView{CodeRecovery: summary})
	for name, out := range map[string]string{"html": html.String(), "md": md} {
		// HTML escapes the apostrophe (Ren&#39;Py); both renderers must
		// still label the path as an asset archive.
		if !strings.Contains(out, "assets/private.mp3") || !strings.Contains(out, "asset archive") {
			t.Fatalf("%s report does not label the renpy archive:\n%s", name, out)
		}
		if strings.Contains(out, "Some embedded code could not be inspected") || strings.Contains(out, "Incomplete: some embedded code remains unresolved") {
			t.Fatalf("%s report claims incomplete recovery for a classified archive:\n%s", name, out)
		}
	}
}
