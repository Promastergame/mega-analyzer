package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/sourceevidence"
	"mega-analyzer/pkg/internal/types"
)

func TestFindingDetailsShowRepeatedExplanationOnceAndKeepDistinctEvidence(t *testing.T) {
	summary := "Recovered 220 independently verified empty archive entries."
	location := finding.Location{File: "sample.apk", Line: 7}
	item := TypedFindingView{ID: "archive", Title: "Archive recovery", Severity: "medium", Description: summary,
		Explanation: &finding.Explanation{Status: "heuristic", Summary: summary},
		EvidenceItems: []finding.Evidence{
			finding.NewEvidence("zip", summary, summary, location),
			finding.NewEvidence("zip", "Verified local header", "STORE, CRC=0, size=0", location),
		}}
	var output strings.Builder
	(&HTMLReporter{}).buildFindingExplanationRows(&output, []TypedFindingView{item}, findingReviewIndex{})
	html := output.String()
	output.Reset()
	mdRenderer := NewMarkdownRenderer(DefaultOptions())
	mdRenderer.sb = markdownWriter{Writer: &output}
	mdRenderer.renderFindingExplanationRows([]TypedFindingView{item})
	for name, text := range map[string]string{"HTML": html, "Markdown": output.String()} {
		if strings.Count(text, summary) != 1 {
			t.Fatalf("%s repeated its summary: %s", name, text)
		}
		if !strings.Contains(text, "STORE, CRC=0, size=0") || !strings.Contains(text, "sample.apk:7") {
			t.Fatalf("%s lost distinct evidence or its location", name)
		}
		if !strings.Contains(text, "<summary>Evidence") {
			t.Fatalf("%s did not collapse distinct evidence", name)
		}
	}
}

func TestReportPresentationCapsTitlesPathsAndEvidenceWithoutChangingRawResult(t *testing.T) {
	title := "Original title " + strings.Repeat("Ж", 3000) + " end title"
	path := "assets/" + strings.Repeat("random", 639) + "/payload.dex"
	snippet := "unique evidence prefix " + strings.Repeat("very long source ", 300) + " unique evidence suffix"
	result := types.NewAnalysisResult("fixture.apk")
	item := finding.FromLegacy(finding.LegacyInput{RuleID: "fixture.long", Kind: finding.KindMalware, Severity: "medium",
		Title: title, Description: "An archive was recovered.", Evidence: snippet, Location: finding.Location{File: path, Line: 11}})
	item.Explanation = &finding.Explanation{Status: "heuristic", Summary: snippet, Conditions: []string{snippet}}
	result.Findings = []finding.Finding{item}
	result.ArtifactFindings = []types.ArtifactFinding{{Path: path, Reason: title, Payload: snippet, Stages: []string{"static analysis"}}}
	before, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	view := NewViewBuilder(result, DefaultOptions()).Build()
	projected := boundedPresentation(view)
	got := projected.TypedFindings[0]
	if utf8.RuneCountInString(got.Title) > 200 || utf8.RuneCountInString(got.File) > 180 ||
		len(got.EvidenceItems[0].Snippet) > 1024 || len(got.Explanation.Summary) > 1024 {
		t.Fatalf("presentation limits were exceeded: title=%d path=%d snippet=%d summary=%d", utf8.RuneCountInString(got.Title), utf8.RuneCountInString(got.File), len(got.EvidenceItems[0].Snippet), len(got.Explanation.Summary))
	}
	if !strings.HasPrefix(got.File, "assets/") || !strings.Contains(got.File, "/payload.dex") || !strings.Contains(got.File, fmt.Sprintf("[len=%d]", utf8.RuneCountInString(path))) {
		t.Fatalf("long path lost its prefix, suffix or original length: %s", got.File)
	}
	for name, text := range map[string]string{
		"HTML":     NewHTMLReporter(result).WithReportView(&view).BuildHTML(),
		"Markdown": NewMarkdownRenderer(DefaultOptions()).Render(view),
	} {
		if strings.Contains(text, title) || strings.Contains(text, path) || strings.Contains(text, snippet) {
			t.Fatalf("%s retained unbounded data, including in hidden fields", name)
		}
		if !strings.Contains(text, "[len=") || !strings.Contains(text, "preview shortened") || !utf8.ValidString(text) {
			t.Fatalf("%s lost bounded readable evidence", name)
		}
	}
	after, err := json.Marshal(result)
	if err != nil || string(after) != string(before) {
		t.Fatal("presentation changed raw structured evidence", err)
	}
	if view.TypedFindings[0].Title != title || view.TypedFindings[0].Explanation.Summary != snippet {
		t.Fatal("rendering changed the caller's prebuilt view")
	}
}

func TestEvidencePreviewEnforcesOneKiBBoundForUnicodeAndBinary(t *testing.T) {
	for _, raw := range []string{
		strings.Repeat("Ж", 4000),
		"\x7fELF\x00\xff" + strings.Repeat("\x00\x80", 4096),
		strings.Repeat("safe ", 400) + "\x00",
	} {
		preview := explanationPreview(raw)
		if len(preview) > 1024 || !utf8.ValidString(preview) || strings.ContainsRune(preview, 0) {
			t.Fatalf("unsafe or oversized evidence preview: %d bytes", len(preview))
		}
	}
}

func TestEvidenceCompactsLongPathTokensAndKeepsDifferentSourceWhitespace(t *testing.T) {
	path := "assets/" + strings.Repeat("random", 639) + "/payload.dex"
	preview := explanationPreview("Recovered source: " + path + " remains available.")
	if strings.Contains(preview, path) || !strings.Contains(preview, "/payload.dex") || !strings.Contains(preview, fmt.Sprintf("[len=%d]", len(path))) {
		t.Fatal("a path inside prose bypassed the path presentation limit")
	}
	seen := reportTextSet{}
	if !seen.add(`const-string v0, "foo bar"`) || !seen.add(`const-string v0, "foo  bar"`) {
		t.Fatal("distinct source strings were merged as formatting-only duplicates")
	}
}

func TestArtifactDirectRenderBoundsPayloadAndSuppressesDuplicateReason(t *testing.T) {
	path := "assets/" + strings.Repeat("obfuscated", 400) + "/payload.bin"
	payload := "proof " + strings.Repeat("data ", 1000)
	var output strings.Builder
	(&HTMLReporter{}).writeArtifactCard(&output, ArtifactFindingView{Path: path, Reason: "Archive diagnostic", Payload: payload})
	if text := output.String(); strings.Contains(text, path) || strings.Contains(text, payload) || !strings.Contains(text, `<details class="artifact-payload">`) {
		t.Fatal("artifact card bypassed presentation limits")
	}
	output.Reset()
	(&HTMLReporter{}).writeArtifactCard(&output, ArtifactFindingView{Reason: "One archive fact", Payload: "One archive fact"})
	if strings.Count(output.String(), "One archive fact") != 1 {
		t.Fatal("artifact reason repeated as payload")
	}
}

func TestLongDisplayPathsDoNotBreakExactReviewBinding(t *testing.T) {
	path := "assets/" + strings.Repeat("obfuscated", 400) + "/source.xml"
	result := types.NewAnalysisResult("fixture.apk")
	result.Findings = []finding.Finding{finding.FromLegacy(finding.LegacyInput{RuleID: "fixture.review", Kind: finding.KindVulnerability,
		Severity: "medium", Title: "Source check", Evidence: "retained source", Location: finding.Location{File: path, Line: 7}})}
	source := sourceevidence.NewReport()
	source.Checks = []sourceevidence.Check{{ID: "long-source", Kind: "fixture", Summary: "Exact source review remains linked", Status: "supported",
		Citations: []sourceevidence.Citation{{File: path, Line: 7, Snippet: "Verified source line"}}}}
	result.SourceEvidence = &source
	output := NewHTMLReporter(result).BuildHTML()
	if !strings.Contains(output, "Exact source review remains linked") || strings.Contains(output, path) || !strings.Contains(output, "/source.xml") {
		t.Fatal("presentation either broke source binding or exposed the full oversized path")
	}
	if result.SourceEvidence.Checks[0].Citations[0].File != path {
		t.Fatal("review display changed raw citation identity")
	}
}
