package pipeline

import (
	"slices"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

// Regression: URLs that exist only in JavaScript comments (JSDoc links,
// copyright headers) become context references, never endpoint matches or
// cleartext findings; a URL in real code still fires.
func TestJSCommentURLsBecomeContextReferencesNotEndpoints(t *testing.T) {
	content := "/* See https://stackoverflow.com/questions/1 and http://www.example.com/docs */\n" +
		"var api = \"https://api.realgame.net/v1\"; // mirror http://oldschool.example.net/help\n" +
		"// JSDoc @see http://bugs.chromium.org/p/1\n" +
		"function load() { return fetch(api); }\n"
	ctx := makeCtx(content)
	ctx.IsAppCode = true
	analysis := &types.FileAnalysis{Path: "assets/www/js/plugins/Foo.js", IsAppCode: true}

	NewEndpointDetector().Detect(ctx, analysis)

	var patterns []string
	for _, m := range analysis.Matches {
		patterns = append(patterns, m.Pattern)
	}
	if !slices.Contains(patterns, "https://api.realgame.net/v1") {
		t.Fatalf("code URL lost: matches=%+v refs=%+v", analysis.Matches, analysis.NetworkReferences)
	}
	for _, banned := range []string{"stackoverflow.com", "www.example.com", "oldschool.example.net", "bugs.chromium.org"} {
		for _, p := range patterns {
			if strings.Contains(p, banned) {
				t.Errorf("comment URL %s became an endpoint match: %s", banned, p)
			}
		}
	}
	commentRefs := 0
	for _, ref := range analysis.NetworkReferences {
		if ref.Role == networkrefs.CommentReferenceRole {
			commentRefs++
			if len(ref.RoleEvidence) == 0 {
				t.Errorf("comment reference without role evidence: %+v", ref)
			}
		}
	}
	if commentRefs < 3 {
		t.Fatalf("comment URLs not retained as context references: %+v", analysis.NetworkReferences)
	}

	// Cleartext detector: comment http:// links and placeholder hosts must
	// not produce cleartext findings; the real-code https URL is not
	// cleartext at all, and a real http:// endpoint in code still fires.
	clearContent := "/* docs http://www.pixijs.com/guide */\n" +
		"var a = \"http://www.example.com/x\";\n" +
		"var b = \"http://api.realgame.net/v1\";\n"
	cctx := makeCtx(clearContent)
	cctx.IsAppCode = true
	clearAnalysis := &types.FileAnalysis{Path: "assets/www/js/main.js", IsAppCode: true}
	NewVulnNetworkDetector().Detect(cctx, clearAnalysis)
	var cleartext []string
	for _, m := range clearAnalysis.Matches {
		if m.Category == types.CategoryCleartextTraffic {
			cleartext = append(cleartext, m.Pattern)
		}
	}
	if len(cleartext) != 1 || cleartext[0] != "http://api.realgame.net/v1" {
		t.Fatalf("cleartext findings = %v, want only the real http endpoint", cleartext)
	}
}
