package pipeline

import (
	"bytes"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const decoyProviderMarker = "Provider missing in decoy mode"
const decoyProviderRule = "android.loader.decoy_provider_mode"

// DecoyProviderDetector distinguishes the diagnostic string from the concrete
// AppComponentFactory fallback that replaces a missing provider with a stub.
type DecoyProviderDetector struct{}

func NewDecoyProviderDetector() *DecoyProviderDetector { return &DecoyProviderDetector{} }
func (d *DecoyProviderDetector) Name() string          { return "decoy_provider" }
func (d *DecoyProviderDetector) SupportsFile(ft types.FileType, _ string) bool {
	switch ft {
	case types.FileTypeSmali, types.FileTypeDex, types.FileTypeNative, types.FileTypeXML, types.FileTypeJSON, types.FileTypeText, types.FileTypeProperties:
		return true
	}
	return false
}

func (d *DecoyProviderDetector) Detect(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	index := bytes.Index(ctx.Content, []byte(decoyProviderMarker))
	if index < 0 {
		return
	}
	// Replace the old category-only matcher hit; retain the original source
	// literal and method evidence under this rule's stable identity.
	analysis.Matches = slices.DeleteFunc(analysis.Matches, func(m types.Match) bool {
		return m.Category == types.CategoryMalware && m.Pattern == "Decoy-mode hidden application loader" && m.Metadata["rule_id"] == ""
	})
	line := 1 + bytes.Count(ctx.Content[:index], []byte{'\n'})
	loc := finding.Location{File: analysis.Path, Line: line}
	evidence := []finding.Evidence{finding.NewEvidence("decoy_mode_literal", "Explicit decoy-mode diagnostic", decoyProviderMarker, loc)}
	severity, kind, status := types.SeverityInfo, "inventory", "observation"
	description := "An explicit decoy-mode provider diagnostic is present. The literal alone does not establish a hidden application, provider substitution or runtime behavior."
	class := ctx.Class
	if class == nil {
		class = analysis.SmaliClass
	}
	if class != nil {
		for _, method := range class.Methods {
			var literal *types.StringConstant
			for i := range method.StringConsts {
				if strings.Contains(method.StringConsts[i].Value, decoyProviderMarker) {
					literal = &method.StringConsts[i]
					break
				}
			}
			if literal == nil {
				continue
			}
			loc.Class, loc.Method = class.Name, method.FullSignature(class.Name)
			if literal.Line > 0 {
				loc.Line = literal.Line
			}
			evidence[0] = finding.NewEvidence("decoy_mode_literal", "Explicit decoy-mode diagnostic in a parsed method", literal.Value, loc)
			if !ctx.IsAppCode || analysis.IsLibrary || method.Name != "instantiateProvider" || strings.ReplaceAll(strings.Trim(method.ReturnType, "L;"), ".", "/") != "android/content/ContentProvider" {
				continue
			}
			providerCall := false
			for _, invoke := range method.Invokes {
				owner := strings.ReplaceAll(strings.Trim(invoke.Class, "L;"), ".", "/")
				if invoke.Method == "instantiateProvider" && (owner == "android/app/AppComponentFactory" || owner == "androidx/core/app/CoreComponentFactory") {
					providerCall = true
				}
			}
			var instructions []string
			for _, instruction := range method.Instructions {
				instructions = append(instructions, instruction.Raw)
			}
			if len(instructions) == 0 {
				instructions = method.Body
			}
			body := strings.Join(instructions, "\n")
			caughtMissing := false
			for _, handler := range method.TryCatches {
				if handler.ExceptionType == "java.lang.ClassNotFoundException" || handler.ExceptionType == "java/lang/ClassNotFoundException" {
					caughtMissing = true
					body += "\n.catch Ljava/lang/ClassNotFoundException; {" + handler.StartLabel + " .. " + handler.EndLabel + "} " + handler.HandlerLabel
				}
			}
			stub := ""
			for _, instruction := range instructions {
				instruction = strings.TrimSpace(instruction)
				if !strings.HasPrefix(instruction, "new-instance ") {
					continue
				}
				_, typ, ok := strings.Cut(instruction, ",")
				typ = strings.TrimSpace(typ)
				if !ok || !strings.HasPrefix(typ, "L") || !strings.HasSuffix(typ, ";") {
					continue
				}
				lower := strings.ToLower(typ)
				if strings.HasPrefix(typ, "Ljava/") || strings.HasPrefix(typ, "Landroid/") || !strings.Contains(lower, "provider") || (!strings.Contains(lower, "noop") && !strings.Contains(lower, "stub")) {
					continue
				}
				stub = instruction
				break
			}
			if !providerCall || !caughtMissing || stub == "" || !strings.Contains(body, "return-object") {
				continue
			}
			severity, kind, status = types.SeverityMedium, "malware", "heuristic"
			description = "An app-owned instantiateProvider override calls the Android provider factory, catches ClassNotFoundException, logs an explicit decoy-mode diagnostic and constructs a named no-op/stub provider. This supports an intentional provider-substitution/decoy capability. Activation, hidden payload loading and runtime execution remain unverified."
			evidence = append(evidence, finding.NewEvidence("provider_substitution", "Same-method provider factory, missing-class handler and stub allocation", body, loc))
			break
		}
	}
	m := newMatch(types.CategoryMalware, analysis.Path, loc.Line, description, decoyProviderMarker, false)
	m.Severity, m.Score, m.EvidenceType, m.Confidence = severity, 0, "decoy_provider_context", "high"
	if severity == types.SeverityMedium {
		m.Score = 7
	}
	m.ClassName, m.MethodName = loc.Class, loc.Method
	m.Metadata = map[string]string{"rule_id": decoyProviderRule, "title": "Decoy-mode provider substitution", "finding_kind": kind, "detector": d.Name()}
	m.Evidence = evidence
	m.Explanation = &finding.Explanation{Status: status, Summary: description, Limitations: []string{"This static finding does not establish a downloaded payload, successful execution or malware-family attribution."}}
	analysis.Matches = append(analysis.Matches, m)
}
