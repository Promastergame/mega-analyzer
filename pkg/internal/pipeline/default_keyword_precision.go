package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// Default keyword observations should describe operations, not every repeated
// type mention. Explicit user lists and severity overrides retain their intent.
// Source provenance is set only for the exact shipped list by its constructor.
func suppressDefaultCodeReferenceKeywords(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	if ctx == nil || ctx.Class == nil || analysis == nil || ctx.FileType != types.FileTypeSmali {
		return
	}
	hasDefaultReference := false
	for _, match := range analysis.Matches {
		if isDefaultReferenceKeyword(match) {
			hasDefaultReference = true
			break
		}
	}
	if !hasDefaultReference {
		return
	}
	lines := strings.Split(string(ctx.Content), "\n")
	preciseLoads := make(map[int]map[string]bool)
	deviceCalls := make(map[int]bool)
	for _, match := range analysis.Matches {
		if match.EvidenceType == dynLoadEvidenceAST && match.Category == types.CategoryDynamicLoad {
			method, kind := dynLoadMethodIndex(ctx.Class, match.Line), dynLoadReferenceKind(match.Text+" "+match.Pattern)
			if method >= 0 && kind != "" {
				if preciseLoads[method] == nil {
					preciseLoads[method] = make(map[string]bool)
				}
				preciseLoads[method][kind] = true
			}
		}
		if isDefaultReferenceKeyword(match) && isDeviceMethodKeyword(match.Pattern) && match.Line > 0 && match.Line <= len(lines) && strings.HasPrefix(strings.TrimSpace(lines[match.Line-1]), "invoke-") {
			deviceCalls[match.Line] = true
		}
	}
	kept := analysis.Matches[:0]
	for _, match := range analysis.Matches {
		if isDefaultReferenceKeyword(match) && match.Line > 0 && match.Line <= len(lines) {
			raw := strings.TrimSpace(lines[match.Line-1])
			if isSmaliTypeReferenceOnly(raw) {
				continue
			}
			pattern := strings.ToLower(match.Pattern)
			if pattern == "telephonymanager" && deviceCalls[match.Line] {
				// Keep the specific getIMEI/getSubscriberId observation on this
				// call, rather than also counting the owner's type as a second hit.
				continue
			}
			if match.Metadata["keyword_tag"] == "dynamic" && !strings.HasPrefix(raw, "const-string") {
				method, kind := dynLoadMethodIndex(ctx.Class, match.Line), dynLoadReferenceKind(raw)
				if method >= 0 && preciseLoads[method][kind] {
					continue
				}
			}
		}
		kept = append(kept, match)
	}
	analysis.Matches = kept
}

func isDefaultReferenceKeyword(match types.Match) bool {
	if match.Category != types.CategoryCustomKeyword || match.Metadata["keyword_source"] != "builtin_default" || match.Metadata["severity"] != "" {
		return false
	}
	switch strings.ToLower(match.Pattern) {
	case "dexclassloader", "pathclassloader", "inmemorydexclassloader", "dalvik.system.dexfile":
		return match.Metadata["keyword_tag"] == "dynamic"
	case "telephonymanager", "getdeviceid", "getsubscriberid", "getimei", "getline1number":
		return match.Metadata["keyword_tag"] == "device"
	}
	return false
}

func isDeviceMethodKeyword(pattern string) bool {
	switch strings.ToLower(pattern) {
	case "getdeviceid", "getsubscriberid", "getimei", "getline1number":
		return true
	}
	return false
}

func isSmaliTypeReferenceOnly(line string) bool {
	for _, prefix := range []string{".class ", ".super ", ".implements ", ".field ", ".method ", ".local ", ".param ", "check-cast ", "instance-of "} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}
