package report

import (
	"path/filepath"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// friendly_names.go — human-readable display names for analysis file keys.
//
// Recovered payloads are keyed by content hash on disk
// ("recovered_code/<sha>.so") to stay collision-free, but bare hashes make
// the report unreadable. The artifact registry keeps the original source
// path (artifact.Metadata["source_path"]), so display names resolve through
// it. Nested-container entries additionally carry an "[inner: <container>]"
// tag so a wrapper file and a decrypted-payload file of the same name stay
// distinguishable (two AndroidManifest.xml entries in Files to inspect).

// recoveredSourcePaths indexes "recovered_code/<sha>.<ext>" keys by the
// original source path recorded in the CodeRecovery artifact registry.
func recoveredSourcePaths(artifacts []types.RecoveredArtifact) map[string]string {
	index := make(map[string]string, len(artifacts))
	for _, a := range artifacts {
		source := a.Metadata["source_path"]
		if source == "" || a.SHA256 == "" {
			continue
		}
		ext := a.Kind
		if ext == "elf" {
			ext = "so"
		}
		index["recovered_code/"+a.SHA256+"."+ext] = source
	}
	return index
}

// provenanceTag returns " [inner: base.apk]" for paths recovered from a
// nested container ("assets/X (AES-decrypted)!/base.apk!/AndroidManifest.xml")
// and "" for plain top-level paths.
func provenanceTag(p string) string {
	parts := strings.Split(strings.ReplaceAll(p, "\\", "/"), "!/")
	if len(parts) < 2 {
		return ""
	}
	if container := parts[len(parts)-2]; container != "" {
		return " [inner: " + container + "]"
	}
	return ""
}

// friendlyFileName resolves a recovered_code hash key to the original file
// name and appends the provenance tag:
//
//	recovered_code/<sha>.so                       → libkeepalive_engine.so [inner: base.apk]
//	assets/X!/base.apk!/AndroidManifest.xml       → AndroidManifest.xml [inner: base.apk]
//	AndroidManifest.xml                           → AndroidManifest.xml (unchanged)
func friendlyFileName(index map[string]string, p string) string {
	normalized := strings.ReplaceAll(p, "\\", "/")
	if source, ok := index[normalized]; ok {
		return filepath.Base(source) + provenanceTag(source)
	}
	// Smali files are named after their class only (a.smali, b.smali), so a
	// bare basename repeats across packages and says nothing. Show the
	// package path instead: x1/b.smali, com/amiroid/a2048/MainActivity.smali.
	if strings.HasSuffix(normalized, ".smali") {
		return smaliDisplayPath(normalized) + provenanceTag(normalized)
	}
	return filepath.Base(normalized) + provenanceTag(normalized)
}

// smaliDisplayPath strips the dex-root segment (smali/, smali_classes2/,
// ...) and returns the remaining package path of a smali file.
func smaliDisplayPath(normalized string) string {
	parts := strings.Split(normalized, "/")
	for i, part := range parts {
		if part == "smali" || strings.HasPrefix(part, "smali_classes") {
			if i+1 < len(parts) {
				return strings.Join(parts[i+1:], "/")
			}
			break
		}
	}
	if len(parts) > 2 {
		return strings.Join(parts[len(parts)-2:], "/")
	}
	return parts[len(parts)-1]
}
