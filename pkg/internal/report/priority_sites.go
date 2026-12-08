package report

import (
	"fmt"
	"path"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func (b *ViewBuilder) prioritySiteKey(file string, line int) string {
	file = path.Clean(strings.ReplaceAll(file, "\\", "/"))
	root := strings.TrimSuffix(path.Clean(strings.ReplaceAll(b.result.TargetDir, "\\", "/")), "/")
	if root != "." && len(file) > len(root) && file[len(root)] == '/' &&
		(file[:len(root)] == root || (len(root) > 1 && root[1] == ':' && strings.EqualFold(file[:len(root)], root))) {
		// Preserve archive-member casing while removing the host path prefix.
		file = file[len(root)+1:]
	} else if strings.Contains(file, ":") || strings.HasPrefix(file, "/") {
		file = reviewPath(file)
	}
	return fmt.Sprintf("%s\x00%d", file, line)
}

func actionableFinding(item finding.Finding) bool {
	return item.Kind == finding.KindMalware || item.Kind == finding.KindVulnerability
}

func canonicalActionableCount(result *types.AnalysisResult) int {
	count := 0
	for _, item := range finding.Dedupe(result.Findings) {
		if actionableFinding(item) {
			count++
		}
	}
	return count
}

// Flag the exact actionable source sites. Permission prerequisites and other
// lines in the same method/file do not inherit an operation's review priority.
func (b *ViewBuilder) isPriorityMatch(match types.Match, file string) bool {
	if match.IsCritical {
		return true
	}
	if b.prioritySites == nil {
		b.prioritySites = map[string]bool{}
		for _, item := range finding.Dedupe(b.result.Findings) {
			if !actionableFinding(item) {
				continue
			}
			for _, evidence := range item.Evidence {
				if evidence.Type == "rule_permission" || evidence.Type == "manifest_permission" || evidence.Type == "permission" {
					continue
				}
				loc := evidence.Location
				if loc.File != "" && loc.Line > 0 {
					b.prioritySites[b.prioritySiteKey(loc.File, loc.Line)] = true
				}
			}
			// A directly constructed finding may carry only a source location.
			if len(item.Evidence) == 0 {
				for _, loc := range item.Locations {
					if loc.File != "" && loc.Line > 0 {
						b.prioritySites[b.prioritySiteKey(loc.File, loc.Line)] = true
					}
				}
			}
		}
	}
	return b.prioritySites[b.prioritySiteKey(firstNonEmpty(match.File, file), match.Line)]
}
