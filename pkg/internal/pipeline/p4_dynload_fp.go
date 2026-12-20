// Presence-only DYNAMIC_LOAD suppression. The matcher and keyword detector
// can describe each type reference around one constructor as another loading
// incident. Parsed constructor evidence represents that operation once. Raw
// references in its method are redundant; another method or an unresolved
// reflective string is not cleared by a constructor elsewhere in the file.
// Operand-resolved private constructors also outrank generic type presence.

package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// dynLoadEvidenceAST marks matches emitted by the operand-resolving detector.
const dynLoadEvidenceAST = "smali_ast_dataflow"

// dynLoadPresencePatterns mirrors the loader patterns in matcher/patterns.go
// that fire on class-name presence alone.
var dynLoadPresencePatterns = []string{
	"dexclassloader",
	"pathclassloader",
	"dalvik.system.dexfile",
	"dalvik/system/dexfile",
}

// dynLoadRefutedSignals are presence signals the resolver can disprove.
// SignalInMemoryDexClassLoader is intentionally absent: the AST detector always
// flags in-memory loading, so it can never be the refuted one.
var dynLoadRefutedSignals = []SignalType{SignalDexClassLoader, SignalDexFileLoad}

func isPresenceOnlyDynLoad(m *types.Match) bool {
	if m.Category != types.CategoryDynamicLoad || m.EvidenceType == dynLoadEvidenceAST {
		return false
	}
	for _, field := range [2]string{m.Text, m.Pattern} {
		if field == "" {
			continue
		}
		lowered := strings.ToLower(field)
		for _, p := range dynLoadPresencePatterns {
			if strings.Contains(lowered, p) {
				return true
			}
		}
	}
	return false
}

// dynLoadASTRefutes reports whether the parsed AST proves there is no
// dynamic-load finding in this file. Only ever consulted for files that already
// carry a presence hit, so the extra resolver pass is negligible.
func dynLoadASTRefutes(ctx *FileDetectContext) bool {
	if ctx == nil || ctx.FileType != types.FileTypeSmali || ctx.Class == nil {
		return false // no AST ⇒ nothing is proven ⇒ keep the signal
	}
	probe := types.FileAnalysis{Path: ctx.Path}
	for i := range ctx.Class.Methods {
		detectDynamicLoadInMethod(&ctx.Class.Methods[i], ctx.Class, &probe)
		if len(probe.Matches) > 0 {
			return false
		}
	}
	return true
}

// suppressRefutedDexLoaderSignals runs inside the threat-signal detector, right
// before file signals are merged into the APK-wide aggregator
// (threat_detectors.go:178-183).
func suppressRefutedDexLoaderSignals(ctx *FileDetectContext, fs *FileSignals) {
	if fs == nil || len(fs.Signals) == 0 {
		return
	}
	if !fs.HasAny(dynLoadRefutedSignals...) {
		return
	}
	if !dynLoadASTRefutes(ctx) {
		return
	}
	for _, sig := range dynLoadRefutedSignals {
		hit, ok := fs.Signals[sig]
		if !ok {
			continue
		}
		if hit != nil {
			fs.Score -= hit.Weight
		}
		delete(fs.Signals, sig)
	}
	if fs.Score < 0 {
		fs.Score = 0
	}
}

// suppressPresenceOnlyDynamicLoad runs after the detector chain, once both the
// byte matcher and the AST detector have contributed their matches
// (workers.go, right after p.runDetectors).
func suppressPresenceOnlyDynamicLoad(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	if ctx == nil || analysis == nil || ctx.FileType != types.FileTypeSmali {
		return
	}
	// No AST ⇒ no authoritative verdict ⇒ keep the conservative signal.
	if ctx.Class == nil || len(analysis.Matches) == 0 {
		return
	}
	suppressDefaultCodeReferenceKeywords(ctx, analysis)

	// Index by source method and loader kind, not method name: overloaded
	// methods may share a name and native-load findings do not cover DEX use.
	proofs := make(map[int]map[string]bool)
	presenceOnly := false
	for i := range analysis.Matches {
		m := &analysis.Matches[i]
		if m.Category != types.CategoryDynamicLoad {
			continue
		}
		if m.EvidenceType == dynLoadEvidenceAST {
			method, kind := dynLoadMethodIndex(ctx.Class, m.Line), dynLoadReferenceKind(m.Text+" "+m.Pattern)
			if method >= 0 && kind != "" {
				if proofs[method] == nil {
					proofs[method] = make(map[string]bool)
				}
				proofs[method][kind] = true
			}
			continue
		}
		if isPresenceOnlyDynLoad(m) {
			presenceOnly = true
		}
	}
	if !presenceOnly {
		return
	}

	refuted := make(map[int]map[string]bool)
	lines := strings.Split(string(ctx.Content), "\n")
	// Presence hits on class-declaration lines (.super PathClassLoader;)
	// belong to no method, so the per-method proof below cannot retire
	// them. Fall back to a class-wide AST pass: if no method establishes
	// a high-severity (external-storage) load, the header presence hit
	// is the same subclass declaration the AST already graded info.
	classWideASTStrong := -1 // -1 unknown, 0 none, 1 strong present
	kept := analysis.Matches[:0]
	for i := range analysis.Matches {
		m := &analysis.Matches[i]
		if isPresenceOnlyDynLoad(m) && m.Line > 0 && m.Line <= len(lines) {
			raw := strings.TrimSpace(lines[m.Line-1])
			method, kind := dynLoadMethodIndex(ctx.Class, m.Line), dynLoadReferenceKind(m.Text+" "+m.Pattern)
			if method < 0 && kind != "" && !strings.HasPrefix(raw, "const-string") {
				if classWideASTStrong < 0 {
					classWideASTStrong = 0
					probe := types.FileAnalysis{Path: ctx.Path}
					for mi := range ctx.Class.Methods {
						detectDynamicLoadInMethod(&ctx.Class.Methods[mi], ctx.Class, &probe)
					}
					for _, pm := range probe.Matches {
						if pm.Severity == types.SeverityHigh || pm.Severity == types.SeverityCritical {
							classWideASTStrong = 1
						}
					}
				}
				if classWideASTStrong == 0 {
					continue
				}
			}
			// Literal class names can be used by a separate reflective loading
			// path; a direct constructor does not disprove that path.
			if method >= 0 && kind != "" && !strings.HasPrefix(raw, "const-string") {
				if proofs[method][kind] {
					continue
				}
				if refuted[method] == nil {
					refuted[method] = dynLoadRefutedConstructors(&ctx.Class.Methods[method], ctx.Class)
				}
				if refuted[method][kind] {
					continue
				}
			}
		}
		kept = append(kept, analysis.Matches[i])
	}
	analysis.Matches = kept
}

func dynLoadMethodIndex(class *types.SmaliClass, line int) int {
	if class == nil || line <= 0 {
		return -1
	}
	for i := range class.Methods {
		method := &class.Methods[i]
		if method.LineStart > 0 && line >= method.LineStart && line <= method.LineEnd {
			return i
		}
	}
	return -1
}

func dynLoadReferenceKind(text string) string {
	lower := strings.ToLower(text)
	for _, kind := range []string{"inmemorydexclassloader", "dexclassloader", "pathclassloader", "dalvik.system.dexfile", "dalvik/system/dexfile"} {
		if strings.Contains(lower, kind) {
			return kind
		}
	}
	return ""
}

// Only a supported direct constructor that was resolved without a finding can
// refute its type-presence match. Unsupported DexFile calls and reflection are
// retained; silence from an unrelated detector is not proof of a safe source.
func dynLoadRefutedConstructors(method *types.SmaliMethod, class *types.SmaliClass) map[string]bool {
	refuted := make(map[string]bool)
	for _, raw := range method.Body {
		call, ok := parseCryptoInvoke(strings.TrimSpace(raw))
		if !ok || call.method != "<init>" || len(call.registers) < 2 {
			continue
		}
		if call.classDesc == "Ldalvik/system/DexClassLoader;" || call.classDesc == "Ldalvik/system/PathClassLoader;" {
			refuted[dynLoadReferenceKind(call.classDesc)] = true
		}
	}
	probe := types.FileAnalysis{}
	detectDynamicLoadInMethod(method, class, &probe)
	for _, match := range probe.Matches {
		delete(refuted, dynLoadReferenceKind(match.Text+" "+match.Pattern))
	}
	return refuted
}
