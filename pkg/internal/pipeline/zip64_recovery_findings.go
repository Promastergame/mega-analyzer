package pipeline

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const malformedZIP64Marker = "[ARCHIVE_MALFORMED_ZIP64_EXTRA_RECOVERED]"
const emptyZIP64Marker = "[ARCHIVE_EMPTY_ZIP64_ENTRIES_RECOVERED]"

func isZIP64RecoveryArtifact(artifact types.ArtifactFinding) bool {
	return strings.HasPrefix(artifact.Reason, malformedZIP64Marker) || strings.HasPrefix(artifact.Reason, emptyZIP64Marker)
}

func zip64RecoveryCounts(artifact types.ArtifactFinding) (malformed, empty int) {
	for _, stage := range artifact.Stages {
		if value, ok := strings.CutPrefix(stage, "zip64-malformed:"); ok {
			malformed, _ = strconv.Atoi(value)
		}
		if value, ok := strings.CutPrefix(stage, "zip64-empty:"); ok {
			empty, _ = strconv.Atoi(value)
		}
	}
	if malformed == 0 && empty == 0 {
		// Read the count from historical diagnostics without carrying their
		// potentially huge entry-name lists into the display description.
		text := artifact.Reason
		if _, rest, ok := strings.Cut(text, "]"); ok {
			text = rest
		}
		for _, field := range strings.Fields(text) {
			if count, err := strconv.Atoi(field); err == nil && count > 0 {
				if strings.HasPrefix(artifact.Reason, emptyZIP64Marker) {
					empty = count
				} else {
					malformed = count
				}
				break
			}
		}
	}
	return max(malformed, empty, 0), max(empty, 0)
}

func zip64RecoveryExamples(artifact types.ArtifactFinding) []string {
	text := artifact.Payload
	if _, rest, ok := strings.Cut(text, "Examples:"); ok {
		text = rest
	} else if text == "" {
		_, text, _ = strings.Cut(artifact.Reason, "Entries (bounded sample):")
	}
	var out []string
	for len(out) < 3 {
		pos := strings.IndexByte(text, '"')
		if pos < 0 {
			break
		}
		text = text[pos:]
		quoted, err := strconv.QuotedPrefix(text)
		if err != nil {
			break
		}
		name, _ := strconv.Unquote(quoted)
		out = append(out, name)
		text = text[len(quoted):]
	}
	return out
}

func newZIP64RecoveryArtifact(path string, malformed, empty int, names []string) types.ArtifactFinding {
	total := max(malformed, empty)
	summary := fmt.Sprintf("Recovered malformed ZIP64 metadata in %d entries.", total)
	if empty > 0 {
		summary = fmt.Sprintf("Recovered malformed ZIP64 metadata in %d entries; %d of them were independently verified empty.", total, empty)
	}
	payload := fmt.Sprintf("%s entries=%d", malformedZIP64Marker, total)
	if empty > 0 {
		payload += fmt.Sprintf("\n%s verified_empty=%d", emptyZIP64Marker, empty)
	}
	var examples []string
	seen := make(map[string]bool)
	for _, name := range names {
		if len(examples) == 3 {
			break
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		examples = append(examples, zip64EvidenceName(name))
	}
	if len(examples) > 0 {
		payload += fmt.Sprintf("\nExamples: %q", examples)
	}
	return types.ArtifactFinding{
		Path: path, Severity: types.SeverityMedium, Title: "Recovered ZIP64 metadata",
		Description: summary, Reason: malformedZIP64Marker + " " + summary, Payload: payload,
		Stages: []string{fmt.Sprintf("zip64-malformed:%d", total), fmt.Sprintf("zip64-empty:%d", empty)},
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

// Older results stored the empty subset as a separate finding. Merge it at
// conversion time so refreshing or rendering those results also produces one
// measured archive diagnostic, without changing the raw recorded artifacts.
func coalesceZIP64RecoveryArtifacts(artifacts []types.ArtifactFinding) []types.ArtifactFinding {
	out := make([]types.ArtifactFinding, 0, len(artifacts))
	indices := make(map[string]int)
	for _, artifact := range artifacts {
		if !isZIP64RecoveryArtifact(artifact) {
			out = append(out, artifact)
			continue
		}
		malformed, empty := zip64RecoveryCounts(artifact)
		names := zip64RecoveryExamples(artifact)
		if index, ok := indices[artifact.Path]; ok {
			previousMalformed, previousEmpty := zip64RecoveryCounts(out[index])
			names = append(zip64RecoveryExamples(out[index]), names...)
			out[index] = newZIP64RecoveryArtifact(artifact.Path, max(previousMalformed, malformed), max(previousEmpty, empty), names)
			continue
		}
		indices[artifact.Path] = len(out)
		out = append(out, newZIP64RecoveryArtifact(artifact.Path, malformed, empty, names))
	}
	return out
}

func typedZIP64RecoveryArtifact(artifact types.ArtifactFinding) (finding.Finding, bool) {
	if !isZIP64RecoveryArtifact(artifact) {
		return finding.Finding{}, false
	}
	malformed, empty := zip64RecoveryCounts(artifact)
	artifact = newZIP64RecoveryArtifact(artifact.Path, malformed, empty, zip64RecoveryExamples(artifact))
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: archiveMalformedZIP64RecoveryRule, Detector: "apk_archive", Kind: finding.KindMalware,
		Category: string(types.CategoryAntiAnalysis), Title: artifact.Title, Description: artifact.Description,
		Severity: "medium", Confidence: 0.95, EvidenceType: "zip_extra_field", Evidence: artifact.Payload,
		Location: finding.Location{File: artifact.Path},
	})
	if len(item.Evidence) > 0 {
		item.Evidence[0].Count = malformed
	}
	item.Explanation = &finding.Explanation{
		Status: "heuristic", Summary: "Repairing the archive metadata allowed static analysis to continue.",
		Limitations: []string{"Malformed metadata can indicate anti-analysis; it does not establish malicious intent or payload execution."},
	}
	return item, true
}
