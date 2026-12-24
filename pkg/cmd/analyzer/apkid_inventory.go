package main

import (
	"fmt"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/apkid"
	"mega-analyzer/pkg/internal/types"
)

func apkidCompilerInventory(matches []apkid.Match) types.ArtifactFinding {
	files := map[string]bool{}
	byName := map[string]map[string]bool{}
	ids := map[string]bool{}
	for _, m := range matches {
		files[m.File] = true
		ids[m.ID] = true
		if byName[m.Name] == nil {
			byName[m.Name] = map[string]bool{}
		}
		byName[m.Name][m.File] = true
	}
	names := make([]string, 0, len(byName))
	for name, entries := range byName {
		names = append(names, fmt.Sprintf("%s (%d entries)", name, len(entries)))
	}
	sort.Strings(names)
	stages := []string{"module: apkid", "sidecar: mobsf/apkid.json", "apkid-id: compiler.summary", "inventory"}
	var targets []string
	for file := range files {
		if file != "" {
			targets = append(targets, "target: "+file)
		}
	}
	sort.Strings(targets)
	stages = append(stages, targets...)
	var ruleIDs []string
	for id := range ids {
		ruleIDs = append(ruleIDs, "compiler-id: "+id)
	}
	sort.Strings(ruleIDs)
	stages = append(stages, ruleIDs...)
	// Mixed-compiler fingerprint: stock d8/r8 (or dx) main DEX files
	// plus a dexlib2-written tail DEX is the classic smali/apktool
	// repack/injection shape. Inventory only — intent needs separate
	// evidence, but the combination itself is a strong marker.
	mixedNote := ""
	if ids["compiler.dexlib2"] && (ids["compiler.d8_r8"] || ids["compiler.dx"] || ids["compiler.r8_no_marker"]) {
		mixedNote = " Mixed compilers: dexlib2 tail DEX alongside d8/r8/dx mains (smali/apktool round-trip repack marker)."
	}
	return types.ArtifactFinding{
		Path: "mobsf/apkid.json", Severity: types.SeverityInfo,
		Title:       "Android compiler fingerprints",
		Reason:      "APKiD compiler inventory: " + strings.Join(names, "; "),
		Description: fmt.Sprintf("%d signature hits across %d entries: %s.%s Full per-entry evidence is in mobsf/apkid.json. Compiler fingerprints describe build artifacts; repackaging and malicious intent require separate evidence.", len(matches), len(files), strings.Join(names, "; "), mixedNote),
		Stages:      stages,
	}
}
