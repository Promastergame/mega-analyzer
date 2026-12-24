// Package apkzip contains archive-name policy and bounded ZIP metadata recovery
// shared by APK readers. Noncanonical parser decoys are rejected before reading.
package apkzip

import (
	"path"
	"strings"
)

// DecoyTarget returns the apparent critical target of a noncanonical path.
// Canonical file-as-directory resource layouts are handled separately by the
// extractor. Traversal remains the extractor's responsibility.
func DecoyTarget(name string) string {
	slash := strings.ReplaceAll(name, "\\", "/")
	for _, part := range strings.Split(slash, "/") {
		if part == ".." {
			return ""
		}
	}
	clean := strings.TrimPrefix(path.Clean(slash), "/")
	if name == clean || clean == "." {
		return ""
	}
	lower := strings.ToLower(clean)
	first, _, _ := strings.Cut(lower, "/")
	critical := first == "androidmanifest.xml" || first == "resources.arsc" || dexName(first)
	critical = critical || strings.HasPrefix(lower, "assets/") || strings.HasPrefix(lower, "lib/") || strings.HasPrefix(lower, "meta-inf/")
	if critical {
		return clean
	}
	return ""
}

func dexName(name string) bool {
	if !strings.HasPrefix(name, "classes") || !strings.HasSuffix(name, ".dex") {
		return false
	}
	for _, c := range strings.TrimSuffix(strings.TrimPrefix(name, "classes"), ".dex") {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
