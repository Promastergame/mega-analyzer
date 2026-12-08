package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// Older extraction records carried the heading, description and evidence in
// Reason alone. Keep their diagnostics in the body instead of truncating them
// into a card title. Explicit titles from current scanners remain authoritative.
func artifactDisplayText(artifact types.ArtifactFinding, ruleID string) (title, description string) {
	fixedTitle := ""
	switch ruleID {
	case "archive.resource_limit":
		fixedTitle = "ZIP extraction limit exceeded"
	case "archive.invalid_data":
		fixedTitle = "Invalid ZIP data"
	case "archive.fake_encrypted_entry_recovered":
		fixedTitle = "Recovered falsely encrypted ZIP entries"
	case "archive.manifest_entry_recovered":
		fixedTitle = "Recovered Android manifest"
	case "archive.resource_entries_skipped":
		fixedTitle = "APK resource entries skipped"
	case "archive.nonresource_entries_skipped":
		fixedTitle = "APK non-resource entries skipped"
	case "archive.path_traversal":
		fixedTitle = "Unsafe archive path blocked"
	case "archive.symlink":
		fixedTitle = "Archive symlink blocked"
	case "archive.path_limit_entries_relocated":
		fixedTitle = "Long archive paths relocated"
	case "native.elf-section-entropy-measurement":
		fixedTitle = "ELF section entropy measurement"
	}
	title = firstNonEmpty(artifact.Title, fixedTitle, artifact.Reason, "Artifact finding")
	description = artifact.Description
	if fixedTitle != "" && description == "" {
		description = artifact.Reason
		if strings.HasPrefix(description, "[") {
			if _, body, ok := strings.Cut(description, "] "); ok {
				description = body
			}
		}
		if ruleID == "native.elf-section-entropy-measurement" {
			description = strings.TrimPrefix(description, fixedTitle+": ")
			if body, _, ok := strings.Cut(description, " (Evidence: "); ok {
				description = body
			}
		}
	}
	return title, description
}
