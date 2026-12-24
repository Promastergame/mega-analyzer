package report

import (
	"bufio"
	"fmt"
	"html"
	"io"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

type htmlWriter interface {
	io.Writer
	WriteString(string) (int, error)
}

// ═══════════════════════════════════════════════════════════════════════════════
// HTML REPORTER — Modern Interactive Report Generator v2
// Enhanced: Context Viz, Severity Scale, Filters++, Heatmap, Export,
//           Signal Chain, Confidence Chart, Pattern Tree, Timeline,
//           Comparative Rating, Pattern Explanations, Tooltips
// ═══════════════════════════════════════════════════════════════════════════════

type HTMLReporter struct {
	result                  *types.AnalysisResult
	mdOpts                  MarkdownOptions
	htmlOpts                HTMLOptions
	artifacts               *ArtifactsView
	intelligence            *StaticIntelligenceView
	reportView              *ReportView
	intelligenceExportsDone bool
}

func NewHTMLReporter(result *types.AnalysisResult) *HTMLReporter {
	return &HTMLReporter{
		result:   result,
		mdOpts:   DefaultOptions(),
		htmlOpts: DefaultHTMLOptions(),
	}
}

func (r *HTMLReporter) WithMarkdownOptions(opts MarkdownOptions) *HTMLReporter {
	r.mdOpts = opts
	return r
}

func (r *HTMLReporter) WithOptions(opts HTMLOptions) *HTMLReporter {
	r.htmlOpts = normalizeHTMLOptions(opts)
	return r
}

// WithArtifacts attaches the opt-in Artifacts panel data. Pass nil to
// disable the section entirely (default).
func (r *HTMLReporter) WithArtifacts(view *ArtifactsView) *HTMLReporter {
	r.artifacts = view
	return r
}

// WithReportView reuses view data built for the other report formats.
func (r *HTMLReporter) WithReportView(view *ReportView) *HTMLReporter {
	r.reportView = view
	return r
}

// WithIntelligenceView supplies shared intelligence and indicates that this
// report set has already written its IOC sidecars.
func (r *HTMLReporter) WithIntelligenceView(view *StaticIntelligenceView) *HTMLReporter {
	r.intelligence = view
	r.intelligenceExportsDone = true
	return r
}

func (r *HTMLReporter) Generate(outputDir string) error {
	if r.result != nil && !r.intelligenceExportsDone {
		if r.intelligence != nil {
			if err := WriteIntelligenceExports(r.result, outputDir, r.intelligence); err != nil {
				return err
			}
		} else {
			v, err := generateIntelligenceExports(r.result, outputDir)
			if err != nil {
				return err
			}
			r.intelligence = &v
		}
	}
	return writeReportFile(outputDir, "REPORT.html", func(w io.Writer) error {
		filtered := newResidualEmojiWriter(w)
		if err := r.GenerateStream(filtered); err != nil {
			return err
		}
		return filtered.Flush()
	})
}

func (r *HTMLReporter) BuildHTML() string {
	var sb strings.Builder
	sb.Grow(768 * 1024)
	if err := r.GenerateStream(&sb); err != nil {
		return r.buildEmptyReport()
	}
	return stripResidualEmoji(sb.String())
}

func (r *HTMLReporter) GenerateStream(w io.Writer) error {
	if r.result == nil {
		_, err := io.WriteString(w, r.buildEmptyReport())
		return err
	}

	builder := NewViewBuilder(r.result, r.mdOpts)
	view := HTMLReportView{}
	if r.reportView != nil {
		view.Report = *r.reportView
		view.Matches = builder.buildHTMLMatches(normalizeHTMLOptions(r.htmlOpts))
	} else {
		view = builder.BuildHTMLView(r.htmlOpts)
	}
	view.Report.Artifacts = r.artifacts
	if r.intelligence != nil {
		view.Report.Intelligence = *r.intelligence
	}
	// Resolve exact source identities before shortening display paths.
	reviews := r.findingReviews(view.Report.TypedFindings)
	view = boundedPresentation(view)

	var bw htmlWriter
	var buffered *bufio.Writer
	if asBw, ok := w.(htmlWriter); ok {
		bw = asBw
	} else {
		buffered = bufio.NewWriter(w)
		bw = buffered
	}

	// HTML Head
	fmt.Fprintf(bw, `<!DOCTYPE html><html lang="%s"><head>`, r.mdOpts.Language.code())
	bw.WriteString("<meta charset=\"utf-8\">")
	bw.WriteString("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
	generatorName := "APK Analyzer"
	titleLabel := "APK analysis report - %s"
	if view.Report.Meta.BinaryTarget {
		generatorName = "Mega Analyzer"
		titleLabel = "Binary analysis report - %s"
	}
	fmt.Fprintf(bw, "<meta name=\"generator\" content=\"%s v%s\">", generatorName, html.EscapeString(view.Report.Meta.EngineVersion))
	fmt.Fprintf(bw, "<title>%s</title>", html.EscapeString(reportTitlePreview(fmt.Sprintf(r.ui(titleLabel), view.Report.Meta.TargetName))))
	// Inline data-URI favicon: report tabs open from blob origins behind a
	// sandboxing CSP that blocks every external fetch, so the browser tab
	// would otherwise show a generic page icon.
	bw.WriteString(`<link rel="icon" type="image/png" href="` + reportFaviconDataURI + `">`)
	bw.WriteString("<style>")
	bw.WriteString(r.buildStyles())
	bw.WriteString("</style></head><body>")
	bw.WriteString(iconSprite)

	// Sidebar Navigation
	r.buildSidebar(bw, view)

	// Main Content
	bw.WriteString(`<main class="main"><button class="mobile-nav" id="mobile-nav" aria-controls="sidebar" aria-expanded="false">` + icon("menu-2") + ` ` + r.ui("Sections") + `</button>`)

	if view.Report.BundleAnalysis != nil && view.Report.BundleAnalysis.Standalone {
		r.buildBundleOverview(bw, view.Report)
		r.buildQuickActions(bw)
		r.buildArtifactFindingsSection(bw, view)
		r.buildEvidenceGraphSection(bw, view)
	} else {
		r.buildHeroSection(bw, view)
		r.buildOnlineProbeSection(bw, view)
		r.buildStatsCards(bw, view)
		r.buildRecoveredComponents(bw, view.Report.RecoveredComponents)
		r.buildCodeRecovery(bw, view.Report.CodeRecovery, view.Report.TypedFindings)
		r.buildManifestDeepLinks(bw, view.Report.DeepLinks)
		r.buildQuickActions(bw)

		// ── NEW SECTIONS ──
		r.buildIntelligence(bw, view.Report.Intelligence)
		r.buildNetworkIndicators(bw, view.Report.NetworkIndicators)
		r.buildFindingExplanationsWithReviews(bw, view.Report.TypedFindings, reviews)
		r.buildRiskOverview(bw, view)
		r.buildFPFilterSection(bw, view) // NEW: FP Filter
		r.buildHeatmap(bw, view)         // #5
		r.buildSignalChain(bw, view)     // #4 + #9
		r.buildRuleFindingsSection(bw, view)
		r.buildBankingThreatsSection(bw, view)
		r.buildArtifactFindingsSection(bw, view)
		r.buildMachineCodeSection(bw, view)
		r.buildMediaForensicsSection(bw, view) // NEW: Media Forensics
		r.buildDetectionGroups(bw, view)       // enhanced with #1, #7
		r.buildPatternHierarchy(bw, view)      // #12
		r.buildHotspotsSection(bw, view)
		r.buildMatchesSection(bw, view) // enhanced with #1, #6, #7
		r.buildPiracySection(bw, view)
		r.buildConfidenceChart(bw, view) // #11
		r.buildEvidenceGraphSection(bw, view)
		r.buildNcerSection(bw, view)
		r.buildArtifactsSection(bw)

	}

	// Hidden Context Data
	r.buildContextData(bw, view)

	// Footer
	r.buildFooter(bw, view)

	bw.WriteString("</main>")

	// Modals
	r.buildModal(bw)
	r.buildExportModal(bw)   // #10
	r.buildFeedbackModal(bw) // ML Feedback Modal

	// Tooltip container
	bw.WriteString(`<div id="tooltip" class="tooltip" hidden></div>`)

	// Toast container
	bw.WriteString(`<div id="toast-container" class="toast-container"></div>`)

	// JavaScript
	bw.WriteString("<script>")
	bw.WriteString(r.buildJS())
	bw.WriteString("</script>")

	bw.WriteString("</body></html>")

	if buffered != nil {
		// bufio latches the first write error; surface it instead of
		// dropping it in a deferred Flush.
		return buffered.Flush()
	}
	return nil
}

// ═══════════════════════════════════════════════════════════════════════════════
// SECTION BUILDERS
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildEmptyReport() string {
	return fmt.Sprintf(`<!DOCTYPE html><html lang="%s"><head><meta charset="utf-8">
<title>`+r.ui("APK analysis report")+`</title>
<style>body{font-family:system-ui;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;background:#0a1118;color:#dbe9f6}
.empty{text-align:center;padding:40px}.empty h1{font-size:48px;margin:0 0 16px}.empty p{color:#8ea7be}</style></head>
<body>%s<div class="empty"><h1>%s</h1><h2>`+r.ui("No analysis results")+`</h2><p>`+r.ui("No scan data available for this file.")+`</p></div></body></html>`,
		r.mdOpts.Language.code(),
		iconSprite,
		icon("inbox"))
}
