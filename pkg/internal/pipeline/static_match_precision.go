package pipeline

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// The ELF inventory retains the exact offset. Suppress a sidecar's coarser
// description only when that same file contains the same HTTP literal.
func removeRedundantNativeURLArtifacts(result *types.AnalysisResult) {
	urlsByFile := make(map[string]map[string]bool)
	for _, file := range result.Files {
		if file == nil || file.Type != types.FileTypeNative {
			continue
		}
		for _, match := range file.Matches {
			if digest := match.Metadata["http_url_digest"]; match.Metadata["rule_id"] == nativeNetworkStringRule && digest != "" {
				filePath := firstNonEmpty(match.File, file.Path)
				if urlsByFile[filePath] == nil {
					urlsByFile[filePath] = make(map[string]bool)
				}
				urlsByFile[filePath][digest] = true
			}
		}
	}
	result.ArtifactFindings = slices.DeleteFunc(result.ArtifactFindings, func(artifact types.ArtifactFinding) bool {
		rest, ok := strings.CutPrefix(artifact.Reason, "[network] Cleartext HTTP URL: string: ")
		if !ok {
			return false
		}
		raw, _, _ := strings.Cut(rest, " (Evidence: ")
		return urlsByFile[artifact.Path][fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))]
	})
}

// Keep the specific observation when another detector describes the same
// literal. Distinct HTTP references and crypto operations stay in the scan.
func removeRedundantStaticMatches(result *types.AnalysisResult) {
	for _, file := range result.Files {
		if file == nil || len(file.Matches) < 2 {
			continue
		}
		var keyLines map[int]bool
		var resolverURLs map[string]bool
		for _, match := range file.Matches {
			switch match.Metadata["rule_id"] {
			case embeddedAESKeyCandidateRule:
				if keyLines == nil {
					keyLines = make(map[int]bool)
				}
				keyLines[match.Line] = true
			case publicDNSURLRule:
				if resolverURLs == nil {
					resolverURLs = make(map[string]bool)
				}
				resolverURLs[match.Pattern] = true
			}
		}
		if len(keyLines)+len(resolverURLs) == 0 {
			continue
		}
		file.Matches = slices.DeleteFunc(file.Matches, func(m types.Match) bool {
			if m.IsCritical || m.Metadata["rule_id"] != "" {
				return false
			}
			switch m.Category {
			case types.CategoryEncryptedData:
				return m.Pattern == "AES encryption" && m.Line > 0 && keyLines[m.Line]
			case types.CategoryCleartextTraffic:
				return resolverURLs[normalizeEndpoint(m.Pattern)]
			}
			return false
		})
	}
}
