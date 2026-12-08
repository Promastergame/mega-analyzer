package pipeline

import (
	"bytes"
	"debug/elf"
	"fmt"

	"mega-analyzer/pkg/internal/analyzer"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const nativeSOFormatRule = "native.so_non_elf"

// An Android .so may live in assets rather than lib/<abi>. Keep an explicit
// observation when its extension sends it to native analysis but its bytes
// cannot be examined as an ELF image. Otherwise unknown formats disappear
// silently when both native parsers reject them.
func inspectSharedObjectFormat(content []byte, analysis *types.FileAnalysis) {
	if fastLowerExt(analysis.Path) != ".so" || bytes.HasPrefix(content, []byte(elf.ELFMAG)) {
		return
	}
	const maxEntropyBytes = 1 << 20
	measured := content[:min(len(content), maxEntropyBytes)]
	entropy := analyzer.CalculateEntropy(measured)
	coverage := "complete"
	if len(measured) < len(content) {
		coverage = "prefix only"
	}
	title := "Non-ELF content in a .so file"
	description := "A file named as an Android shared library has no ELF magic and cannot be audited as a directly loadable ELF shared object."
	if len(measured) >= 4096 && entropy > 7.5 {
		description += " Its measured bytes have high entropy, which can occur in compressed or encrypted data, protected assets or decoy files."
	}
	evidence := fmt.Sprintf("file_bytes=%d; magic=%x; entropy=%.3f/8; measured_bytes=%d; entropy_coverage=%s", len(content), content[:min(len(content), 8)], entropy, len(measured), coverage)
	m := newMatch(types.CategoryNative, analysis.Path, 0, title, evidence, false)
	m.Severity, m.Score, m.Confidence, m.EvidenceType = types.SeverityInfo, 0, "high", "native_format"
	m.Context = description
	m.Metadata = map[string]string{"rule_id": nativeSOFormatRule, "title": title, "finding_kind": "inventory"}
	m.Evidence = []finding.Evidence{finding.NewEvidence("native_format", title, evidence, finding.Location{File: analysis.Path})}
	m.Explanation = &finding.Explanation{Status: "observation", Summary: description,
		Limitations: []string{"The extension and entropy do not establish a packer, executable payload, runtime loading or malicious behavior. ELF machine-code analysis does not cover this file."},
		NextChecks:  []string{"Identify the actual format and trace any asset extraction, decoding and native loading before assigning behavior."}}
	analysis.Matches = append(analysis.Matches, m)
}
