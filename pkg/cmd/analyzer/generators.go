package main

import (
	"fmt"
	"strings"

	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

// ═══════════════════════════════════════════════════════════════════════════════
// REPORT GENERATORS
// ═══════════════════════════════════════════════════════════════════════════════

type generatorEntry struct {
	name string
	gen  func(outputDir string) error
}

type GeneratorRegistry struct {
	result     *types.AnalysisResult
	mdOpts     report.MarkdownOptions
	artifacts  *report.ArtifactsView
	jsonBodies report.JSONBodies
	// Disabled exporters stay disabled when a later With* call rebuilds the
	// list; -no-html used to be undone by --artifacts.
	markdownDisabled bool
	htmlDisabled     bool
	jsonDisabled     bool
	generators       []generatorEntry
	sharedView       *report.ReportView
}

func NewGeneratorRegistry(result *types.AnalysisResult, mdOpts report.MarkdownOptions) *GeneratorRegistry {
	r := &GeneratorRegistry{
		result: result,
		mdOpts: mdOpts,
	}
	r.rebuildGenerators()
	return r
}

// WithArtifacts attaches an opt-in Artifacts view to the JSON / HTML
// generators. nil keeps the section out of the output.
func (r *GeneratorRegistry) WithArtifacts(view *report.ArtifactsView) *GeneratorRegistry {
	r.artifacts = view
	r.rebuildGenerators()
	return r
}

// WithJSONCompact switches the JSON report to the compact export: findings,
// matches, evidence and coverage without verbatim smali bodies. false restores
// the full dump. Both select the JSON report, undoing an earlier DisableJSON.
func (r *GeneratorRegistry) WithJSONCompact(compact bool) *GeneratorRegistry {
	r.jsonBodies = report.JSONBodiesFull
	if compact {
		r.jsonBodies = report.JSONBodiesCompact
	}
	r.selectJSON()
	return r
}

// WithJSONBodies selects the class detail of analysis.json (see
// report.JSONBodies) and, like WithJSONCompact, re-enables a disabled JSON
// report.
func (r *GeneratorRegistry) WithJSONBodies(mode report.JSONBodies) *GeneratorRegistry {
	r.jsonBodies = mode
	r.selectJSON()
	return r
}

func (r *GeneratorRegistry) selectJSON() {
	r.jsonDisabled = false
	r.rebuildGenerators()
}

func (r *GeneratorRegistry) rebuildGenerators() {
	result := r.result
	mdOpts := r.mdOpts
	artifacts := r.artifacts
	all := []generatorEntry{
		{
			name: "Markdown report",
			gen: func(outputDir string) error {
				return report.NewMarkdownReporter(result).WithOptions(mdOpts).WithReportView(r.sharedView).Generate(outputDir)
			},
		},
		{
			name: "JSON report",
			gen: func(outputDir string) error {
				reporter := report.NewJSONReporter(result).WithArtifacts(artifacts).WithBodies(r.jsonBodies)
				if r.sharedView != nil {
					reporter.WithIntelligenceView(&r.sharedView.Intelligence)
				}
				return reporter.Generate(outputDir)
			},
		},
		{
			name: "HTML report",
			gen: func(outputDir string) error {
				reporter := report.NewHTMLReporter(result).WithMarkdownOptions(mdOpts).WithArtifacts(artifacts)
				if r.sharedView != nil {
					reporter.WithReportView(r.sharedView).WithIntelligenceView(&r.sharedView.Intelligence)
				}
				return reporter.Generate(outputDir)
			},
		},
	}
	r.generators = r.generators[:0]
	for _, g := range all {
		if g.name == "Markdown report" && r.markdownDisabled ||
			g.name == "JSON report" && r.jsonDisabled ||
			g.name == "HTML report" && r.htmlDisabled {
			continue
		}
		r.generators = append(r.generators, g)
	}
}

func (r *GeneratorRegistry) DisableMarkdown() {
	r.markdownDisabled = true
	r.rebuildGenerators()
}

func (r *GeneratorRegistry) DisableHTML() {
	r.htmlDisabled = true
	r.rebuildGenerators()
}

func (r *GeneratorRegistry) DisableJSON() {
	r.jsonDisabled = true
	r.rebuildGenerators()
}

func (r *GeneratorRegistry) generatorNames() []string {
	names := make([]string, 0, len(r.generators))
	for _, g := range r.generators {
		names = append(names, g.name)
	}
	return names
}

func (r *GeneratorRegistry) GenerateAll(outputDir string, output *Output) error {
	if len(r.generators) == 0 {
		return nil
	}
	var failures []string
	if r.result != nil {
		view := report.NewViewBuilder(r.result, r.mdOpts).Build()
		r.sharedView = &view
		// The sidecars (IOC.*, FINGERPRINT.json) used to be tied to the JSON
		// and HTML exporters. They carry no sources and sibling reports read
		// FINGERPRINT.json for campaign matching, so a Markdown-only set gets
		// them too.
		if len(r.generators) > 0 {
			if err := report.WriteIntelligenceExports(r.result, outputDir, &r.sharedView.Intelligence); err != nil {
				failures = append(failures, fmt.Sprintf("intelligence exports: %v", err))
				if output != nil {
					output.Warning("Failed to generate intelligence exports: %v", err)
				}
			}
		}
	}

	for _, g := range r.generators {
		if err := g.gen(outputDir); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", g.name, err))
			if output != nil {
				output.Warning("Failed to generate %s: %v", g.name, err)
			}
			continue
		}

		if output != nil {
			output.Success("%s generated", g.name)
		}
	}

	if len(failures) > 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}

	return nil
}
