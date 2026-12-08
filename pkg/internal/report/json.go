package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"

	"mega-analyzer/pkg/buildinfo"
	"mega-analyzer/pkg/internal/types"
)

// JSONReporter writes AnalysisResult without buffering the whole structure
// in memory. The previous implementation relied on json.Encoder.Encode, which
// builds the full JSON into an internal buffer before flushing. Large reports
// (e.g., 40k files, 180k matches, 380k call graph nodes) could exceed the
// available RAM when pretty-printed. We now stream field-by-field to keep the
// peak memory low.
type JSONReporter struct {
	result                  *types.AnalysisResult
	artifacts               *ArtifactsView
	bodies                  JSONBodies
	intelligence            *StaticIntelligenceView
	intelligenceExportsDone bool
}

func NewJSONReporter(result *types.AnalysisResult) *JSONReporter {
	return &JSONReporter{result: result}
}

// JSONBodies selects how much of the parsed classes the files section carries.
// On packed apps the decompiled classes are most of the file: measured 128 of
// 153 MB on the 2026-11-03 corpus run and ~350 MB on a 180k-method sample.
type JSONBodies string

const (
	// JSONBodiesCompact drops the parsed class of every file. Findings,
	// matches, evidence and coverage stay complete: they are the triage
	// payload. Sources remain in the HTML report and the original binary.
	JSONBodiesCompact JSONBodies = "compact"
	// JSONBodiesApp keeps application classes in full and reduces library
	// classes to signatures (see methodSignatures).
	JSONBodiesApp JSONBodies = "app"
	// JSONBodiesFull is the complete dump, including decompiled library code.
	JSONBodiesFull JSONBodies = "full"
)

// WithArtifacts attaches an opt-in artifacts view that will be serialised
// into the JSON output. nil disables the additional section.
func (r *JSONReporter) WithArtifacts(view *ArtifactsView) *JSONReporter {
	r.artifacts = view
	return r
}

// WithCompact drops smali method bodies from the files section: true selects
// JSONBodiesCompact, false restores JSONBodiesFull.
func (r *JSONReporter) WithCompact(compact bool) *JSONReporter {
	r.bodies = JSONBodiesFull
	if compact {
		r.bodies = JSONBodiesCompact
	}
	return r
}

// WithBodies selects the class detail of the files section. Bodies are
// dropped at write time via a shallow copy, so the shared result stays intact
// for every other consumer.
func (r *JSONReporter) WithBodies(mode JSONBodies) *JSONReporter {
	r.bodies = mode
	return r
}

// methodSignatures copies the methods without anything derived from their
// body. The method list and its order are kept, so per-method findings stay
// addressable in the export.
func methodSignatures(methods []types.SmaliMethod) []types.SmaliMethod {
	signatures := make([]types.SmaliMethod, len(methods))
	for i, m := range methods {
		m.Body, m.Instructions = nil, nil
		m.Invokes, m.Conditions = nil, nil
		m.StringConsts, m.FieldAccesses = nil, nil
		m.Labels, m.Returns, m.Switches, m.TryCatches = nil, nil, nil, nil
		signatures[i] = m
	}
	return signatures
}

// WithIntelligenceView shares the static intelligence result with sibling
// exporters. It also marks the report set's sidecars as already written.
func (r *JSONReporter) WithIntelligenceView(view *StaticIntelligenceView) *JSONReporter {
	r.intelligence = view
	r.intelligenceExportsDone = true
	return r
}

func (r *JSONReporter) Generate(outputDir string) error {
	if err := writeReportFile(outputDir, "analysis.json", r.GenerateStream); err != nil {
		return err
	}
	if r.result != nil && !r.intelligenceExportsDone {
		if r.intelligence != nil {
			return WriteIntelligenceExports(r.result, outputDir, r.intelligence)
		}
		_, err := generateIntelligenceExports(r.result, outputDir)
		return err
	}
	return nil
}

func (r *JSONReporter) GenerateStream(dst io.Writer) error {
	if r == nil || r.result == nil {
		return fmt.Errorf("cannot export a nil analysis result")
	}
	w := bufio.NewWriterSize(dst, 1<<20) // 1MB buffer for fewer syscalls

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")

	// encTight writes compact JSON for the two bulk sections (files,
	// call_graph). Pretty-printing re-indents every FileAnalysis through
	// encoding/json's appendIndent, which allocates a second full-size buffer
	// per file — measured ~5 GB of churn on a 16k-class APK. The output stays
	// valid JSON; only the whitespace inside those entries changes.
	encTight := json.NewEncoder(w)
	encTight.SetEscapeHTML(false)

	written := make(map[string]bool)
	writeField := func(first *bool, name string, writeValue func() error) error {
		written[name] = true
		if !*first {
			if _, err := w.WriteString(",\n"); err != nil {
				return err
			}
		} else {
			if _, err := w.WriteString("\n"); err != nil {
				return err
			}
			*first = false
		}

		if _, err := w.WriteString(fmt.Sprintf("\"%s\": ", name)); err != nil {
			return err
		}
		return writeValue()
	}

	writeSlice := func(first *bool, name string, itemsLen int, next func(i int) (any, error)) error {
		return writeField(first, name, func() error {
			if _, err := w.WriteString("["); err != nil {
				return err
			}
			for i := 0; i < itemsLen; i++ {
				if i > 0 {
					if _, err := w.WriteString(","); err != nil {
						return err
					}
				}
				if _, err := w.WriteString("\n"); err != nil {
					return err
				}
				val, err := next(i)
				if err != nil {
					return err
				}
				if err := enc.Encode(val); err != nil {
					return err
				}
			}
			if itemsLen > 0 {
				if _, err := w.WriteString("\n"); err != nil {
					return err
				}
			}
			_, err := w.WriteString("]")
			return err
		})
	}

	firstField := true
	if _, err := w.WriteString("{"); err != nil {
		return err
	}

	if err := writeField(&firstField, "timestamp", func() error { return enc.Encode(r.result.Timestamp) }); err != nil {
		return err
	}
	if err := writeField(&firstField, "duration", func() error { return enc.Encode(r.result.Duration) }); err != nil {
		return err
	}
	if err := writeField(&firstField, "target_dir", func() error { return enc.Encode(r.result.ShareableTargetName()) }); err != nil {
		return err
	}
	if err := writeField(&firstField, "app_package", func() error { return enc.Encode(r.result.AppPackage) }); err != nil {
		return err
	}
	if err := writeField(&firstField, "stats", func() error { return enc.Encode(r.result.Stats) }); err != nil {
		return err
	}
	if err := writeField(&firstField, "files_by_type", func() error { return enc.Encode(r.result.FilesByType) }); err != nil {
		return err
	}
	if err := writeField(&firstField, "matches_by_category", func() error { return enc.Encode(r.result.MatchesByCategory) }); err != nil {
		return err
	}

	if len(r.result.Files) > 0 {
		if err := writeField(&firstField, "files", func() error {
			if _, err := w.WriteString("{"); err != nil {
				return err
			}

			keys := make([]string, 0, len(r.result.Files))
			for k := range r.result.Files {
				keys = append(keys, k)
			}
			sort.Strings(keys)

			for i, k := range keys {
				if i > 0 {
					if _, err := w.WriteString(",\n"); err != nil {
						return err
					}
				} else {
					if _, err := w.WriteString("\n"); err != nil {
						return err
					}
				}

				keyBytes, err := json.Marshal(k)
				if err != nil {
					return err
				}
				if _, err := w.Write(keyBytes); err != nil {
					return err
				}
				if _, err := w.WriteString(":"); err != nil {
					return err
				}
				file := r.result.Files[k]
				switch {
				case r.bodies == JSONBodiesCompact:
					entry := *file
					entry.SmaliClass = nil
					err = encTight.Encode(&entry)
				case r.bodies == JSONBodiesApp && file.SmaliClass != nil && !file.IsAppCode:
					entry := *file
					signatures := *file.SmaliClass
					signatures.Methods = methodSignatures(file.SmaliClass.Methods)
					entry.SmaliClass = &signatures
					err = encTight.Encode(&entry)
				default:
					err = encTight.Encode(file)
				}
				if err != nil {
					return err
				}
			}

			if len(keys) > 0 {
				if _, err := w.WriteString("\n"); err != nil {
					return err
				}
			}
			_, err := w.WriteString("}")
			return err
		}); err != nil {
			return err
		}
	}

	if r.result.CallGraph != nil && len(r.result.CallGraph.Nodes) > 0 {
		if err := writeField(&firstField, "call_graph", func() error {
			if _, err := w.WriteString("{\"nodes\":{"); err != nil {
				return err
			}

			keys := make([]string, 0, len(r.result.CallGraph.Nodes))
			for k := range r.result.CallGraph.Nodes {
				keys = append(keys, k)
			}
			sort.Strings(keys)

			for i, k := range keys {
				if i > 0 {
					if _, err := w.WriteString(",\n"); err != nil {
						return err
					}
				} else {
					if _, err := w.WriteString("\n"); err != nil {
						return err
					}
				}
				keyBytes, err := json.Marshal(k)
				if err != nil {
					return err
				}
				if _, err := w.Write(keyBytes); err != nil {
					return err
				}
				if _, err := w.WriteString(":"); err != nil {
					return err
				}
				if err := encTight.Encode(r.result.CallGraph.Nodes[k]); err != nil {
					return err
				}
			}

			if len(keys) > 0 {
				if _, err := w.WriteString("\n"); err != nil {
					return err
				}
			}
			_, err := w.WriteString("}}")
			return err
		}); err != nil {
			return err
		}
	}

	if len(r.result.Correlations) > 0 {
		if err := writeSlice(&firstField, "correlations", len(r.result.Correlations), func(i int) (any, error) {
			return r.result.Correlations[i], nil
		}); err != nil {
			return err
		}
	}

	if len(r.result.Hotspots) > 0 {
		if err := writeSlice(&firstField, "hotspots", len(r.result.Hotspots), func(i int) (any, error) {
			return r.result.Hotspots[i], nil
		}); err != nil {
			return err
		}
	}

	if len(r.result.Recommendations) > 0 {
		if err := writeSlice(&firstField, "recommendations", len(r.result.Recommendations), func(i int) (any, error) {
			return r.result.Recommendations[i], nil
		}); err != nil {
			return err
		}
	}

	if len(r.result.RuleMatches) > 0 {
		if err := writeSlice(&firstField, "rule_matches", len(r.result.RuleMatches), func(i int) (any, error) {
			return r.result.RuleMatches[i], nil
		}); err != nil {
			return err
		}
	}

	// An explicit empty findings array distinguishes a clean typed report
	// from older exports that silently omitted the entire findings contract.
	if err := writeSlice(&firstField, "findings", len(r.result.Findings), func(i int) (any, error) {
		return r.result.Findings[i], nil
	}); err != nil {
		return err
	}
	if err := writeField(&firstField, "report_metadata", func() error {
		return enc.Encode(map[string]any{
			"schema_version":   1,
			"analyzer_version": buildinfo.Version,
			"commit":           buildinfo.CommitHash,
			"build_date":       buildinfo.BuildDate,
		})
	}); err != nil {
		return err
	}

	if r.result.Piracy != nil {
		if err := writeField(&firstField, "piracy", func() error { return enc.Encode(r.result.Piracy) }); err != nil {
			return err
		}
	}

	if len(r.result.MachineCodeReports) > 0 {
		if err := writeSlice(&firstField, "machine_code_reports", len(r.result.MachineCodeReports), func(i int) (any, error) {
			return r.result.MachineCodeReports[i], nil
		}); err != nil {
			return err
		}
	}

	if r.result.DecisionAI != nil {
		if err := writeField(&firstField, "decision_ai", func() error { return enc.Encode(r.result.DecisionAI) }); err != nil {
			return err
		}
	}
	if r.result.FPFilterResults != nil {
		if err := writeField(&firstField, "fp_filter_results", func() error { return enc.Encode(r.result.FPFilterResults) }); err != nil {
			return err
		}
	}

	if r.result.NcerResult != nil {
		if err := writeField(&firstField, "ncer", func() error { return enc.Encode(r.result.NcerResult) }); err != nil {
			return err
		}
	}

	// The result contract grows as detectors gain evidence and coverage data.
	// Preserve all exported fields, including ones absent from the original
	// streaming writer. Keep large slices streamed one item at a time.
	value := reflect.ValueOf(r.result).Elem()
	for i := 0; i < value.NumField(); i++ {
		field := value.Type().Field(i)
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if !field.IsExported() || name == "-" || written[name] {
			continue
		}
		if name == "" {
			name = field.Name
		}
		v := value.Field(i)
		if strings.Contains(options, "omitempty") && emptyJSONValue(v) {
			continue
		}
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() != reflect.Uint8 {
			if err := writeSlice(&firstField, name, v.Len(), func(j int) (any, error) {
				return v.Index(j).Interface(), nil
			}); err != nil {
				return err
			}
		} else if err := writeField(&firstField, name, func() error { return enc.Encode(v.Interface()) }); err != nil {
			return err
		}
	}

	if r.artifacts != nil {
		if err := writeField(&firstField, "schema_version", func() error { return enc.Encode("2.1") }); err != nil {
			return err
		}
		if err := writeField(&firstField, "artifacts", func() error { return enc.Encode(r.artifacts) }); err != nil {
			return err
		}
	}

	if _, err := w.WriteString("\n}"); err != nil {
		return err
	}

	// Surface buffered-write/close errors instead of dropping them in a
	// deferred Flush: a full disk previously produced truncated JSON.
	return w.Flush()
}

// Match encoding/json's omitempty semantics (a zero struct is not empty).
func emptyJSONValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Interface, reflect.Pointer:
		return v.IsZero()
	}
	return false
}
