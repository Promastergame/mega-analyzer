package report

import (
	"fmt"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// Strip only a numeric report line suffix, preserving Windows drive names.
func reportSourcePath(source string) string {
	if at := strings.LastIndexByte(source, ':'); at >= 0 {
		if _, err := strconv.Atoi(source[at+1:]); err == nil {
			return source[:at]
		}
	}
	return source
}

func recoveredStageParent(a types.RecoveredArtifact, byHash map[string]types.RecoveredArtifact, owners map[string]string) string {
	parent := a.Metadata["parent_sha256"]
	id := owners[parent]
	if id == "" || id == owners[a.SHA256] {
		return ""
	}
	seen := map[string]bool{a.SHA256: true}
	for depth := 0; parent != ""; depth++ {
		if depth >= 64 || seen[parent] {
			return ""
		}
		seen[parent] = true
		next, ok := byHash[parent]
		if !ok {
			return ""
		}
		parent = next.Metadata["parent_sha256"]
	}
	return id
}

// APK descendants retain their APK stage. Loose DEX/ELF images need an
// explicit recovered stage too; source offsets identify members of the same
// decrypted container, rather than separate execution stages.
func addRecoveredCodeStages(artifacts []types.RecoveredArtifact, stages *[]StageView, owners map[string]string, index map[string]int) {
	byHash := make(map[string]types.RecoveredArtifact, len(artifacts))
	for _, artifact := range artifacts {
		if artifact.SHA256 != "" {
			byHash[artifact.SHA256] = artifact
		}
	}
	groups, resolving := map[string]string{}, map[string]bool{}
	var ownerFor func(string, int) string
	ownerFor = func(hash string, depth int) string {
		if id := owners[hash]; id != "" {
			return id
		}
		a, ok := byHash[hash]
		if !ok || hash == "" || depth >= 64 || resolving[hash] || a.Kind != "dex" && a.Kind != "elf" {
			return ""
		}
		resolving[hash] = true
		defer delete(resolving, hash)
		if parent := a.Metadata["parent_sha256"]; parent != "" {
			if id := ownerFor(parent, depth+1); id != "" {
				owners[hash] = id
				return id
			}
		}
		source, _, _ := strings.Cut(a.Metadata["source_path"], "#offset=")
		key := a.Metadata["parent_sha256"] + "\x00" + source
		if source == "" {
			key = hash
		}
		id := groups[key]
		if id == "" {
			id = "stage-" + fmt.Sprint(len(*stages)+1)
			groups[key], index[id] = id, len(*stages)
			*stages = append(*stages, StageView{ID: id, Source: codeRecoverySource(source), Parent: "outer", Recovery: "Recovered " + a.Kind + " container; execution unverified"})
		}
		owners[hash] = id
		return id
	}
	for _, a := range artifacts {
		ownerFor(a.SHA256, 0)
	}
}
