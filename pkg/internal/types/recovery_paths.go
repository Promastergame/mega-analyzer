package types

import (
	"path"
	"strings"
)

// RecoveredAssetSourcePaths expands the ordered asset names in recovery provenance.
func RecoveredAssetSourcePaths(source string) []string {
	if strings.TrimSpace(source) == "" {
		return nil
	}
	root, _, _ := strings.Cut(path.Clean(strings.ReplaceAll(source, "\\", "/")), "!/")
	const marker = "/[numeric-shards:"
	index := strings.Index(root, marker)
	if index < 0 {
		if root != "" {
			return []string{root}
		}
		return nil
	}
	if !strings.HasSuffix(root, "]") {
		return nil
	}
	var sources []string
	for _, name := range strings.Split(root[index+len(marker):len(root)-1], ",") {
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\") {
			return nil
		}
		sources = append(sources, path.Join(root[:index], name))
	}
	return sources
}
