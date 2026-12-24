package report

import (
	"fmt"
	"html"
	"strings"
)

// The negative label belongs to the protection model's taxonomy. Preserve the
// raw class in diagnostics/JSON while avoiding a green "safe method" verdict.
func gnnPredictionLabel(class string) string {
	if class == "benign" {
		return "no licensing/protection pattern (model class: benign)"
	}
	return class
}

func (r *HTMLReporter) buildGNNDiagnosticsSection(w htmlWriter) {
	d := r.result.GNNDiagnostics
	if d == nil {
		return
	}
	lang := r.mdOpts.Language
	w.WriteString(`<section class="section" id="gnn-coverage"><h2 class="section-title">` + icon("cpu") + `<span>` + lang.pick("GNN coverage", "Покрытие модели GNN") + `</span></h2>`)
	w.WriteString(`<p class="section-desc">Model scope: licensing and protection patterns in retained method graphs. A negative class is not a malware-safety verdict. Hidden code and malware-family behavior remain unresolved.</p>`)
	fmt.Fprintf(w, `<div class="card"><div class="hotspot-meta"><span>Status: %s</span><span>Visible methods: %d</span><span>Inferred: %d</span><span>Skipped: %d</span><span>Failed: %d</span><span>Not processed: %d</span></div>`,
		html.EscapeString(d.Status), d.MethodsDiscovered, d.MethodsInferred, d.MethodsSkipped, d.MethodsFailed, d.MethodsNotProcessed)
	short := 0
	for _, method := range d.Methods {
		if method.Reason == "too_few_instructions_for_graph" {
			short++
		}
	}
	if short > 0 {
		fmt.Fprintf(w, `<p>`+lang.pick("Saved diagnostics include %d methods with too few instructions for GNN inference. This count is specific to the protection model.", "В диагностике сохранено %d методов, в которых недостаточно инструкций для GNN. Счётчик относится к модели защиты.")+`</p>`, short)
	}
	// A skipped/disabled classifier has no model identity; don't render
	// empty Model/SHA/Classes lines for it.
	var modelParts []string
	if d.Model.TrainerVersion != "" {
		modelParts = append(modelParts, fmt.Sprintf("Model: %s · Calibration metadata present: %v", html.EscapeString(d.Model.TrainerVersion), d.Model.HasCalibrationMetadata))
	}
	if d.Model.SHA256 != "" {
		modelParts = append(modelParts, fmt.Sprintf("<code>%s</code>", html.EscapeString(d.Model.SHA256)))
	}
	if len(d.Model.Taxonomy) > 0 {
		modelParts = append(modelParts, fmt.Sprintf("Classes: %s", html.EscapeString(strings.Join(d.Model.Taxonomy, ", "))))
	}
	for _, part := range modelParts {
		fmt.Fprintf(w, `<p>%s</p>`, part)
	}
	if d.Model.Dummy {
		w.WriteString(`<p>Random dummy weights: predictions carry no evidence value.</p>`)
	}
	if !d.Model.HasCalibrationMetadata {
		w.WriteString(`<p>` + lang.pick("Calibration metadata is unavailable: model scores are not calibrated probabilities. Zero accepted model findings does not establish absence of vulnerabilities.",
			"Данные калибровки отсутствуют: оценки модели не являются калиброванными вероятностями. Ноль принятых находок модели не подтверждает отсутствие уязвимостей.") + `</p>`)
	}
	if d.Reason != "" {
		fmt.Fprintf(w, `<p>%s</p>`, html.EscapeString(d.Reason))
	}
	if d.Error != "" {
		fmt.Fprintf(w, `<p>Model error: %s</p>`, html.EscapeString(d.Error))
	}
	w.WriteString(`<p><a href="GNN_DIAGNOSTICS.json">Full predictions and skip reasons</a></p></div><div class="hotspots-list">`)
	for _, method := range d.Methods[:min(len(d.Methods), 100)] {
		label := method.Status
		if method.PredictedClass != "" {
			label = gnnPredictionLabel(method.PredictedClass) + " · " + method.Outcome
		}
		fmt.Fprintf(w, `<details class="hotspot-card"><summary><strong>%s</strong> · %s</summary><p><code>%s</code></p>`,
			html.EscapeString(method.Method), html.EscapeString(label), html.EscapeString(method.File))
		if method.Reason != "" {
			fmt.Fprintf(w, `<p>%s</p>`, html.EscapeString(method.Reason))
		}
		if method.PredictedClass != "" {
			fmt.Fprintf(w, `<p>Graph: %s · Nodes: %d · Class score: %.4f · Top-two margin: %.4f · Normalized entropy: %.4f · Quality gate passed: %v</p>`,
				html.EscapeString(method.GraphKind), method.Nodes, method.Confidence, method.Margin, method.NormalizedEntropy, method.PassesQualityGate)
			if !method.PassesQualityGate {
				w.WriteString(`<p>The prediction was not accepted as a finding. It does not overrule static indicators.</p>`)
			}
		}
		w.WriteString(`</details>`)
	}
	if len(d.Methods) > 100 || d.DiagnosticsOmitted > 0 {
		fmt.Fprintf(w, `<p>Showing %d method details. Additional retained diagnostics are available in JSON; %d records were omitted by the diagnostic limit.</p>`, min(len(d.Methods), 100), d.DiagnosticsOmitted)
	}
	w.WriteString(`</div></section>`)
}
