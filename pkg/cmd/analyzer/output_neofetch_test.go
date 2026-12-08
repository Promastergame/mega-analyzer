package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func alignedSummaryResult() *types.AnalysisResult {
	r := types.NewAnalysisResult("/tmp/aligned")
	r.AppPackage = "example.aligned"
	r.Stats.TotalMatches = 105
	r.MatchesByCategory = map[types.Category]int{
		types.CategoryAdShow:                      36,
		types.CategoryNetwork:                     23,
		types.CategorySecurity:                    18,
		types.CategoryManifestInfo:                9,
		types.CategoryCounter:                     5,
		types.CategoryPermissionRule:              5,
		types.CategoryDeviceIdentifierObservation: 4,
		types.CategoryObfuscatedString:            4,
		types.CategoryDynamicLoad:                 1,
	}
	r.RiskProfile = &rating.RiskProfile{
		Scores: &rating.DomainScores{Vulnerabilities: 80, Malware: 92},
	}
	return r
}

func neofetchResult() *types.AnalysisResult {
	r := types.NewAnalysisResult("/tmp/target")
	r.AppPackage = "smellymoo.sand"
	r.Stats.TotalFiles = 833
	r.Stats.AnalyzedFiles = 833
	r.Stats.AppCodeFiles = 1965
	r.Stats.TotalMatches = 1072
	r.Stats.CriticalMatches = 867
	r.MatchesByCategory = map[types.Category]int{
		types.CategoryPiracySite:        900,
		types.CategoryExportedComponent: 75,
		types.CategoryBillingClient:     17,
	}
	return r
}

func renderCard(t *testing.T, theme Theme, r *types.AnalysisResult) string {
	t.Helper()
	var buf bytes.Buffer
	o := NewOutputWithWriter(theme, false, &buf)
	o.PrintSystemCard(r, 6686*time.Millisecond)
	return buf.String()
}

// The breakdown must name every module that produced matches and print its
// total, because that is the whole point of the card.
func TestSystemCardListsModulesWithCounts(t *testing.T) {
	out := renderCard(t, NoColorTheme(), neofetchResult())

	for _, want := range []string{"MODULES", "Piracy", "900", "Security", "Billing", "smellymoo.sand", "6.686s", "1072", "867"} {
		if !strings.Contains(out, want) {
			t.Fatalf("card is missing %q:\n%s", want, out)
		}
	}
}

// Modules are ordered by size so the dominant one is read first.
func TestSystemCardOrdersModulesBySize(t *testing.T) {
	out := renderCard(t, NoColorTheme(), neofetchResult())
	piracy := strings.Index(out, "Piracy")
	security := strings.Index(out, "Security")
	billing := strings.Index(out, "Billing")
	if piracy < 0 || security < 0 || billing < 0 {
		t.Fatalf("modules missing:\n%s", out)
	}
	if !(piracy < security && security < billing) {
		t.Fatalf("modules not sorted by count (piracy=%d security=%d billing=%d):\n%s", piracy, security, billing, out)
	}
}

// findLine returns the first rendered line containing marker.
func findLine(lines []string, marker string) (string, bool) {
	for _, ln := range lines {
		if strings.Contains(ln, marker) {
			return ln, true
		}
	}
	return "", false
}

// Colour codes must not disturb column alignment: a coloured row has to have
// exactly the same visible width as the same row without colour.
func TestSystemCardAlignmentIgnoresColor(t *testing.T) {
	plain := strings.Split(renderCard(t, NoColorTheme(), neofetchResult()), "\n")
	colored := strings.Split(renderCard(t, DarkTheme(), neofetchResult()), "\n")

	for _, marker := range []string{"Duration", "Units", "Hotspots", "Piracy", "Security", "Billing"} {
		p, okP := findLine(plain, marker)
		c, okC := findLine(colored, marker)
		if !okP || !okC {
			t.Fatalf("row %q missing (plain=%v colored=%v)", marker, okP, okC)
		}
		if visibleLen(p) != visibleLen(c) {
			t.Fatalf("row %q width differs: plain=%d colored=%d\nplain:  %q\ncolored:%q",
				marker, visibleLen(p), visibleLen(c), p, c)
		}
	}
}

// Every module row must line up in the same columns.
func TestSystemCardModuleRowsAreAligned(t *testing.T) {
	rows := NewOutputWithWriter(NoColorTheme(), false, &bytes.Buffer{}).systemCardModules(neofetchResult())
	if len(rows) < 2 {
		t.Fatalf("expected several module rows, got %d", len(rows))
	}
	width := visibleLen(rows[0])
	for i, r := range rows {
		if visibleLen(r) != width {
			t.Fatalf("module row %d width %d, want %d\n%q", i, visibleLen(r), width, r)
		}
	}
}

func TestSystemCardLongModuleNamesKeepColumns(t *testing.T) {
	rows := NewOutputWithWriter(NoColorTheme(), false, &bytes.Buffer{}).systemCardModules(alignedSummaryResult())
	want := []struct {
		name, count, bar, share string
	}{
		{"Ads", " 36", "████████████████████", " 34%"},
		{"Network", " 23", "████████████▊·······", " 21%"},
		{"Security", " 18", "██████████··········", " 17%"},
		{"Manifest", "  9", "█████···············", "  8%"},
		{"Technical", "  5", "██▊·················", "  4%"},
		{"Threat Rules", "  5", "██▊·················", "  4%"},
		{"Device & App Inventory", "  4", "██▏·················", "  3%"},
		{"Obfuscation", "  4", "██▏·················", "  3%"},
		{"Runtime Code Loading", "  1", "▌···················", " <1%"},
	}
	if len(rows) != len(want) {
		t.Fatalf("got %d rows, want %d: %v", len(rows), len(want), rows)
	}
	for i, expected := range want {
		row := []rune(rows[i])
		if len(row) != 55 {
			t.Fatalf("row %d has %d columns, want 55: %q", i, len(row), rows[i])
		}
		if strings.TrimRight(string(row[:22]), " ") != expected.name ||
			string(row[24:27]) != expected.count || string(row[29:49]) != expected.bar ||
			string(row[51:]) != expected.share {
			t.Errorf("row %d has incorrect text or shifted columns: %q", i, rows[i])
		}
		if string(row[22:24])+string(row[27:29])+string(row[49:51]) != "      " {
			t.Errorf("row %d is missing the two spaces between columns: %q", i, rows[i])
		}
	}
}

func TestSystemCardSummaryColorsPreserveTextAndColumns(t *testing.T) {
	r := alignedSummaryResult()
	plain := NewOutputWithWriter(NoColorTheme(), false, &bytes.Buffer{}).systemCardSummary(r)
	colored := NewOutputWithWriter(DarkTheme(), false, &bytes.Buffer{}).systemCardSummary(r)
	if len(plain) != len(colored) {
		t.Fatalf("color changed summary height: plain=%d colored=%d", len(plain), len(colored))
	}
	ansi := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	for i := range plain {
		if got := ansi.ReplaceAllString(colored[i], ""); got != plain[i] {
			t.Errorf("color changed row %d text:\nplain: %q\ncolor: %q", i, plain[i], got)
		}
		if visibleLen(colored[i]) != visibleLen(plain[i]) {
			t.Errorf("color changed row %d width: plain=%d colored=%d", i, visibleLen(plain[i]), visibleLen(colored[i]))
		}
	}
}

func TestPrintResultsPlacesScoreGaugesAfterModules(t *testing.T) {
	const footer = "Vulnerabilities  80/100 ████████░░   Malware  92/100 █████████░"
	for _, mode := range []struct {
		name string
		tui  bool
	}{{"tui", true}, {"legacy", false}} {
		t.Run(mode.name, func(t *testing.T) {
			var buf bytes.Buffer
			o := NewOutputWithWriter(NoColorTheme(), false, &buf)
			o.SetTUI(mode.tui)
			o.PrintResults(alignedSummaryResult(), time.Second)
			out := buf.String()
			if strings.Count(out, "Vulnerabilities") != 1 || strings.Count(out, "Malware") != 1 {
				t.Fatalf("domain scores must appear once:\n%s", out)
			}
			lines := strings.Split(out, "\n")
			for i, line := range lines {
				if strings.TrimSpace(line) != footer {
					continue
				}
				if i < 2 || !strings.Contains(lines[i-2], "Runtime Code Loading") {
					t.Fatalf("score gauges did not follow the modules:\n%s", out)
				}
				separator := strings.TrimSpace(lines[i-1])
				if separator == "" || strings.Trim(separator, "─") != "" {
					t.Fatalf("missing separator before score gauges: %q", lines[i-1])
				}
				return
			}
			t.Fatalf("score gauges missing:\n%s", out)
		})
	}
}

func TestSystemCardFitsEightyColumnsWithScoreGauges(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	if cols := termCols(); cols != 80 {
		t.Skipf("a real terminal width of %d overrides COLUMNS", cols)
	}
	out := renderCard(t, NoColorTheme(), alignedSummaryResult())
	for i, line := range strings.Split(out, "\n") {
		if width := visibleLen(line); width > 80 {
			t.Errorf("row %d overflows an 80-column terminal (%d columns): %q", i, width, line)
		}
	}
	if strings.Contains(out, neofetchLogo[0]) {
		t.Fatalf("the logo leaves too little room for the score footer:\n%s", out)
	}
}

// A module with matches must never be reported as 0%.
func TestSharePercentNeverHidesSmallModules(t *testing.T) {
	if got := sharePercent(1, 100000); got != "<1%" {
		t.Fatalf("sharePercent(1, 100000) = %q, want \"<1%%\"", got)
	}
	if got := sharePercent(900, 1073); got != "83%" {
		t.Fatalf("sharePercent(900, 1073) = %q, want \"83%%\"", got)
	}
	if got := sharePercent(0, 0); got != "0%" {
		t.Fatalf("sharePercent(0, 0) = %q, want \"0%%\"", got)
	}
}

// A repeated reference to one known piracy site is one site indicator, not a
// percentage-sized share of independent piracy evidence.  The raw count stays
// visible for triage, while the card reports the deduplicated site count.
func TestSystemCardPiracyShowsUniqueSitesInsteadOfRawMatchShare(t *testing.T) {
	r := neofetchResult()
	r.Piracy = &types.PiracyAnalysis{Sites: []string{"androeed.ru"}}

	rows := NewOutputWithWriter(NoColorTheme(), false, &bytes.Buffer{}).systemCardModules(r)
	piracy, ok := findLine(rows, "Piracy")
	if !ok {
		t.Fatalf("Piracy row missing: %v", rows)
	}
	if !strings.Contains(piracy, "900") || !strings.Contains(piracy, "1 site") {
		t.Fatalf("Piracy row should show raw references and one unique site: %q", piracy)
	}
	if strings.Contains(piracy, "83%") {
		t.Fatalf("Piracy row leaked raw-match share instead of unique sites: %q", piracy)
	}
}

// A clean scan has no categories at all; the card must still render.
func TestSystemCardHandlesEmptyResult(t *testing.T) {
	r := types.NewAnalysisResult("/tmp/empty")
	out := renderCard(t, NoColorTheme(), r)
	if out == "" {
		t.Fatal("empty result produced no output")
	}
	if strings.Contains(out, "MODULES") {
		t.Fatalf("MODULES section shown with no matches:\n%s", out)
	}
}

func TestSystemCardQuietPrintsNothing(t *testing.T) {
	var buf bytes.Buffer
	o := NewOutputWithWriter(NoColorTheme(), true, &buf)
	o.PrintSystemCard(neofetchResult(), time.Second)
	if buf.Len() != 0 {
		t.Fatalf("quiet mode wrote %q", buf.String())
	}
}

func TestSystemCardNilResult(t *testing.T) {
	var buf bytes.Buffer
	o := NewOutputWithWriter(NoColorTheme(), false, &buf)
	o.PrintSystemCard(nil, time.Second)
	if buf.Len() != 0 {
		t.Fatalf("nil result wrote %q", buf.String())
	}
}

// Long tails must not grow the card without bound.
func TestSystemCardFoldsLongTail(t *testing.T) {
	r := types.NewAnalysisResult("/tmp/many")
	r.MatchesByCategory = map[types.Category]int{}
	for i, cat := range types.GetAllCategories() {
		r.MatchesByCategory[cat] = 100 - i
	}
	rows := NewOutputWithWriter(NoColorTheme(), false, &bytes.Buffer{}).systemCardModules(r)
	if len(rows) > neofetchMaxRows {
		t.Fatalf("card grew to %d module rows, limit is %d", len(rows), neofetchMaxRows)
	}
}

func TestNeofetchBarClamps(t *testing.T) {
	th := NoColorTheme()
	if got := visibleLen(neofetchBar(th, 500, 100, 10, "")); got != 10 {
		t.Fatalf("overflowing count produced width %d, want 10", got)
	}
	if got := visibleLen(neofetchBar(th, 0, 100, 10, "")); got != 10 {
		t.Fatalf("zero count produced width %d, want 10", got)
	}
	if got := visibleLen(neofetchBar(th, 1, 1000000, 10, "")); got != 10 {
		t.Fatalf("tiny share produced width %d, want 10", got)
	}
	if got := neofetchBar(th, 0, 0, 0, ""); got != "" {
		t.Fatalf("zero width produced %q", got)
	}
}
