package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"path/filepath"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// canonicalArtifactPath keeps archive members in one namespace, independently
// of whether a detector read them through an extraction path or a virtual path.
// External files are retained as external files; their basename is not an
// archive-member identity. This is lexical normalization, not filesystem I/O.
func canonicalArtifactPath(root, source string) string {
	if source == "" {
		return ""
	}
	source = strings.ReplaceAll(source, "\\", "/")
	// Synthetic locations are detector identities, not paths. Likewise, a URI
	// must not be path.Clean'ed into a different scheme.
	if strings.Contains(source, "://") || strings.HasPrefix(source, "rule:") {
		return source
	}
	outer, virtual, hasVirtual := strings.Cut(source, "#code/")
	outer = cleanArtifactPath(outer)
	root = cleanArtifactPath(strings.ReplaceAll(root, "\\", "/"))
	if root != "" {
		if !absoluteArtifactPath(root) {
			if absolute, err := filepath.Abs(filepath.FromSlash(root)); err == nil {
				root = cleanArtifactPath(filepath.ToSlash(absolute))
			}
		}
		if relative, ok := artifactPathWithin(root, outer); ok {
			outer = relative
		} else if !absoluteArtifactPath(outer) {
			// Directory scans can supply a root relative to the current working
			// directory while archive-member paths are already root-relative.
			if absolute, err := filepath.Abs(filepath.FromSlash(outer)); err == nil {
				if relative, ok := artifactPathWithin(root, cleanArtifactPath(filepath.ToSlash(absolute))); ok {
					outer = relative
				}
			}
		}
	}
	if hasVirtual {
		return outer + "#code/" + virtual
	}
	return outer
}

func absoluteArtifactPath(value string) bool {
	return strings.HasPrefix(value, "/") || len(value) >= 3 && value[1] == ':' && value[2] == '/'
}

func cleanArtifactPath(value string) string {
	if value == "" {
		return ""
	}
	unc := strings.HasPrefix(value, "//")
	if len(value) == 3 && value[1] == ':' && value[2] == '/' {
		return value // path.Clean would turn a drive root into drive-relative C:
	}
	value = path.Clean(value)
	if unc && !strings.HasPrefix(value, "//") {
		value = "/" + value
	}
	return value
}

func artifactPathWithin(root, source string) (string, bool) {
	if !absoluteArtifactPath(source) {
		return "", false
	}
	root = strings.TrimSuffix(root, "/")
	if root == "" { // filesystem root
		if strings.HasPrefix(source, "/") && !strings.HasPrefix(source, "//") {
			return strings.TrimPrefix(source, "/"), true
		}
		return "", false
	}
	compareRoot, compareSource := root, source
	if strings.HasPrefix(root, "//") || len(root) > 1 && root[1] == ':' {
		compareRoot, compareSource = strings.ToLower(root), strings.ToLower(source)
	}
	if compareSource == compareRoot {
		return ".", true
	}
	if strings.HasPrefix(compareSource, compareRoot+"/") {
		return source[len(root)+1:], true
	}
	return "", false
}

// normalizeArtifactPaths runs before canonical finding identities are created
// and once after typed conversion to cover evidence added by contextual audits.
// File-map keys already use worker root-relative identifiers; this pass keeps
// those entries intact while unifying references produced by other engines.
func normalizeArtifactPaths(result *types.AnalysisResult) {
	if result == nil {
		return
	}
	norm := func(source string) string { return canonicalArtifactPath(result.TargetDir, source) }
	// Evidence bodies repeat archive paths as plain text (e.g. a resource
	// detector stores RelPath as the matched text). OS separators there
	// must not survive just because headers were canonicalized.
	pathText := func(value string) string {
		if !strings.Contains(value, "\\") || strings.ContainsAny(value, " \t\r\n\"'{};") {
			return value
		}
		return norm(value)
	}
	match := func(item *types.Match) {
		item.File = norm(item.File)
		item.Text = pathText(item.Text)
		item.Pattern = pathText(item.Pattern)
		for i := range item.Evidence {
			item.Evidence[i].Location.File = norm(item.Evidence[i].Location.File)
			item.Evidence[i].Snippet = pathText(item.Evidence[i].Snippet)
		}
		if value, ok := item.Metadata["matched_file"]; ok {
			item.Metadata["matched_file"] = norm(value)
		}
	}
	for _, file := range result.Files {
		if file == nil {
			continue
		}
		file.Path, file.RelPath = norm(file.Path), norm(file.RelPath)
		for i := range file.Matches {
			match(&file.Matches[i])
		}
		for i := range file.DecisionPoints {
			file.DecisionPoints[i].File = norm(file.DecisionPoints[i].File)
		}
	}
	for i := range result.RuleMatches {
		match(&result.RuleMatches[i])
	}
	for i := range result.Findings {
		item := &result.Findings[i]
		for j := range item.Locations {
			item.Locations[j].File = norm(item.Locations[j].File)
		}
		for j := range item.Evidence {
			item.Evidence[j].Location.File = norm(item.Evidence[j].Location.File)
			if normalized := pathText(item.Evidence[j].Snippet); normalized != item.Evidence[j].Snippet {
				item.Evidence[j].Snippet = normalized
				digest := sha256.Sum256([]byte(normalized))
				item.Evidence[j].Digest = hex.EncodeToString(digest[:])
			}
		}
		for j := range item.Provenance {
			item.Provenance[j].SourceArtifact = norm(item.Provenance[j].SourceArtifact)
		}
		for j := range item.Steps {
			item.Steps[j].File = norm(item.Steps[j].File)
		}
	}
	for i := range result.Correlations {
		for j := range result.Correlations[i].Files {
			result.Correlations[i].Files[j] = norm(result.Correlations[i].Files[j])
		}
	}
	for i := range result.Hotspots {
		result.Hotspots[i].Path = norm(result.Hotspots[i].Path)
		for j := range result.Hotspots[i].DecisionPoints {
			result.Hotspots[i].DecisionPoints[j].File = norm(result.Hotspots[i].DecisionPoints[j].File)
		}
	}
	for _, flows := range [][]types.DataFlowFinding{result.DataFlows, result.DataFlowObservations} {
		for i := range flows {
			flows[i].Location.File = norm(flows[i].Location.File)
			for j := range flows[i].Path {
				flows[i].Path[j].File = norm(flows[i].Path[j].File)
			}
		}
	}
	if result.CallGraph != nil {
		for _, node := range result.CallGraph.Nodes {
			if node != nil {
				node.File = norm(node.File)
			}
		}
	}
	for i := range result.ArtifactFindings {
		result.ArtifactFindings[i].Path = norm(result.ArtifactFindings[i].Path)
		for j := range result.ArtifactFindings[i].Paths {
			result.ArtifactFindings[i].Paths[j] = norm(result.ArtifactFindings[i].Paths[j])
		}
		for j := range result.ArtifactFindings[i].Evidence {
			result.ArtifactFindings[i].Evidence[j].Location.File = norm(result.ArtifactFindings[i].Evidence[j].Location.File)
		}
		if result.ArtifactFindings[i].JVMEvidence != nil {
			match(result.ArtifactFindings[i].JVMEvidence)
		}
	}
	for i := range result.MachineCodeReports {
		result.MachineCodeReports[i].Target = norm(result.MachineCodeReports[i].Target)
		for j := range result.MachineCodeReports[i].Findings {
			for k := range result.MachineCodeReports[i].Findings[j].EvidenceItems {
				result.MachineCodeReports[i].Findings[j].EvidenceItems[k].Location.File = norm(result.MachineCodeReports[i].Findings[j].EvidenceItems[k].Location.File)
			}
		}
	}
	for i := range result.GNNFindings {
		result.GNNFindings[i].FilePath = norm(result.GNNFindings[i].FilePath)
	}
	if result.GNNDiagnostics != nil {
		for i := range result.GNNDiagnostics.Methods {
			result.GNNDiagnostics.Methods[i].File = norm(result.GNNDiagnostics.Methods[i].File)
		}
	}
}
