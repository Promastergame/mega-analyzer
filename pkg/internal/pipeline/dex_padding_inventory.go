package pipeline

import (
	"fmt"
	"strconv"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func dexPaddingInventory(job FileJob, classes, methods int64) *types.FileAnalysis {
	analysis := types.NewFileAnalysis(job.RelPath, types.FileTypeDex, job.Size)
	title := "Large family of instruction-validated constant/getter classes"
	description := fmt.Sprintf("%d classes (%d methods) contain only primitive or numeric-string constants, returns, register moves, own-instance field access and Object construction. Declarations remain in the class inventory; these bodies bypass repeated CFG and deobfuscation work. This structure alone does not establish malicious intent.", classes, methods)
	m := newMatch(types.CategoryObfuscatedCode, job.RelPath, 0, "DEX constant/getter class family", title, false)
	m.Severity = types.SeverityInfo
	m.Score = 0
	m.Explanation = &finding.Explanation{Status: "observed", Summary: description}
	m.Metadata = map[string]string{"rule_id": "dex.validated_trivial_class_family", "finding_kind": "inventory", "title": title,
		"classes": strconv.FormatInt(classes, 10), "methods": strconv.FormatInt(methods, 10)}
	analysis.Matches = append(analysis.Matches, m)
	return analysis
}
