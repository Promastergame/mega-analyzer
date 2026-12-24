package apkloader

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"mega-analyzer/pkg/internal/types"
)

// archiveEvidencePath is for display and export, not name validation or ZIP lookup.
// Keep roots, repeated separators and dot segments visible in the evidence.
func archiveEvidencePath(name string) string {
	return strings.ReplaceAll(name, "\\", "/")
}

func archiveEvidencePaths(names []string) []string {
	var out []string
	for _, name := range names {
		out = append(out, archiveEvidencePath(name))
	}
	return out
}

// Keep archive names out of diagnostic headlines. Complete names remain in
// the source archive; representative evidence is bounded before rendering.
func archiveNamePreview(name string) string {
	const limit = 150
	runes := []rune(strings.ToValidUTF8(name, "�"))
	if len(runes) <= limit {
		return name
	}
	suffix := fmt.Sprintf(" [len=%d bytes]", len(name))
	available := limit - utf8.RuneCountInString(suffix) - 1
	head := available * 2 / 3
	return string(runes[:head]) + "…" + string(runes[len(runes)-(available-head):]) + suffix
}

func boundedArchiveNameEvidence(names []string) string {
	var out []string
	limit := len(names)
	if limit > 3 {
		limit = 3
	}
	for _, name := range names[:limit] {
		out = append(out, fmt.Sprintf("%q", archiveNamePreview(archiveEvidencePath(name))))
	}
	if len(names) > len(out) {
		out = append(out, fmt.Sprintf("+%d other entries", len(names)-len(out)))
	}
	return strings.Join(out, "\n")
}

func (e *Extractor) recordLongArchiveNames(files []string, count, longest int) {
	if count == 0 {
		return
	}
	severity := types.SeverityLow
	if longest > 1024 {
		severity = types.SeverityMedium
	}
	e.addFindings([]types.ArtifactFinding{{
		Path: "APK central directory", Title: "Unusually long ZIP entry names",
		Severity: severity,
		Reason:   fmt.Sprintf("[ARCHIVE_LONG_ENTRY_NAMES] %d ZIP entry names exceed 256 bytes; longest: %d bytes. These names can obstruct archive analysis.", count, longest),
		Payload:  boundedArchiveNameEvidence(files),
	}})
}
