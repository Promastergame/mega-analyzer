package sastrules

import (
	"strings"
	"testing"
)

// Regression: the finding title must stay a short heading; the long
// explanation lives in Description (sidecar JSON/Markdown), not in the
// report title that used to be truncated at [len=446].
func TestWebViewSSLBypassTitleIsShortWithDescription(t *testing.T) {
	smali := []byte(`
.class public final Lru/example/AuthFragmentKt;
.method static final lambda$14(Lru/example/ScreenState;)Lkotlin/Unit;
    invoke-virtual {v0}, Landroid/webkit/SslErrorHandler;->proceed()V
    return-object v0
.end method
`)
	dir := writeGovTree(t, map[string][]byte{"smali/ru/example/AuthFragmentKt.smali": smali})
	eng, _ := NewEngineFromEmbedded()
	rep, err := eng.Scan(dir)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, m := range rep.Matches {
		if m.RuleID != "webview_ssl_bypass_proceed" {
			continue
		}
		if m.Title != "WebView SSL error bypass (SslErrorHandler.proceed())" {
			t.Fatalf("title = %q, want short heading", m.Title)
		}
		if len(m.Title) > 80 {
			t.Fatalf("title still carries the long description (%d chars)", len(m.Title))
		}
		if !strings.Contains(m.Description, "MITM") {
			t.Fatalf("long explanation lost from Description: %q", m.Description)
		}
		return
	}
	t.Fatalf("webview_ssl_bypass_proceed did not fire: %v", ruleIDs(rep))
}
