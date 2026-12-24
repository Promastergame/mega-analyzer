package apkloader

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"mega-analyzer/pkg/internal/apkzip"
	"mega-analyzer/pkg/internal/types"
)

func zip64RecoveryArtifact(path string, recovery apkzip.RecoveryInfo) types.ArtifactFinding {
	total := max(recovery.MalformedZIP64Entries, recovery.EmptyZIP64Entries)
	summary := fmt.Sprintf("Recovered malformed ZIP64 metadata in %d entries.", total)
	if recovery.EmptyZIP64Entries > 0 {
		summary = fmt.Sprintf("Recovered malformed ZIP64 metadata in %d entries; %d of them were independently verified empty.", total, recovery.EmptyZIP64Entries)
	}
	payload := fmt.Sprintf("[ARCHIVE_MALFORMED_ZIP64_EXTRA_RECOVERED] entries=%d", total)
	if recovery.EmptyZIP64Entries > 0 {
		payload += fmt.Sprintf("\n[ARCHIVE_EMPTY_ZIP64_ENTRIES_RECOVERED] verified_empty=%d", recovery.EmptyZIP64Entries)
	}
	// The full bounded name inventory remains in Run.APKArchive. Findings need
	// only a few examples, with one empty-entry example when it is available.
	var examples []string
	seen := make(map[string]bool)
	add := func(names []string, cap int) {
		for _, name := range names {
			if len(examples) >= cap {
				break
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			examples = append(examples, zip64EvidenceName(name))
		}
	}
	add(recovery.EntryNames, 2)
	add(recovery.EmptyEntryNames, 3)
	if len(examples) == 0 {
		add(recovery.EntryNames, 3)
	}
	if len(examples) > 0 {
		payload += fmt.Sprintf("\nExamples: %q", examples)
	}
	return types.ArtifactFinding{
		Path: path, Severity: types.SeverityMedium, Title: "Recovered ZIP64 metadata",
		Description: summary, Reason: "[ARCHIVE_MALFORMED_ZIP64_EXTRA_RECOVERED] " + summary,
		Payload: payload, Stages: []string{fmt.Sprintf("zip64-malformed:%d", total), fmt.Sprintf("zip64-empty:%d", recovery.EmptyZIP64Entries)},
	}
}

func zip64EvidenceName(name string) string {
	name = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(name, "?"))
	if len(name) <= 140 {
		return name
	}
	cut := 137
	for !utf8.RuneStart(name[cut]) {
		cut--
	}
	return name[:cut] + "…"
}
