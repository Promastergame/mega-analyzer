package playstore

import (
	"strings"
	"testing"
)

func TestMissingManifestSkipsPlayStore(t *testing.T) {
	report := Analyze("")
	if report.Verdict != "skipped" || report.Metadata == nil || !strings.Contains(report.Metadata.Error, "manifest unavailable") {
		t.Fatalf("missing prerequisites were treated as a store lookup: %+v", report)
	}
	md := report.RenderMarkdown()
	if !strings.Contains(md, "Status: skipped") || strings.Contains(md, "not found") || strings.Contains(md, "invalid package") {
		t.Fatalf("misleading store verdict: %s", md)
	}
}

func TestLookupErrorDoesNotClaimAppIsUnpublished(t *testing.T) {
	report := &Report{Verdict: "unknown", Metadata: &Metadata{Error: "HTTP 503"}}
	md := report.RenderMarkdown()
	if !strings.Contains(md, "HTTP 503") || strings.Contains(md, "App not found") {
		t.Fatalf("transport error became an absence verdict: %s", md)
	}
}
