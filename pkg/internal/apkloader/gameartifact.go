package apkloader

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/gameformats"
	"mega-analyzer/pkg/internal/types"
)

// stageGameArtifact handles a single .rpa / .icns input: it probes the
// header (never extracting or unpickling), writes a small summary.txt
// into a fresh staging directory, and returns that directory so the
// normal pipeline/report flow can describe the artifact.
func (e *Extractor) stageGameArtifact(_ context.Context, path string) (string, error) {
	res := gameformats.ProbeFile(path)
	tempDir, err := os.MkdirTemp(e.TempDir, "game_artifact_*")
	if err != nil {
		return "", &LoaderError{Op: "mkdir_temp", err: err}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "artifact: %s\n", filepath.Base(path))
	fmt.Fprintf(&b, "kind: %s\n", res.Kind)
	fmt.Fprintf(&b, "valid_header: %v\n", res.Valid)
	title := "Game artifact"
	switch {
	case res.Kind == gameformats.KindRPA && res.RPA != nil:
		fmt.Fprintf(&b, "renpy_rpa_version: %s\n", res.RPA.Version)
		fmt.Fprintf(&b, "index_offset: 0x%x\n", res.RPA.IndexOffset)
		fmt.Fprintf(&b, "header_key: 0x%08x\n", res.RPA.Key)
		if res.RPA.Banner != "" {
			fmt.Fprintf(&b, "banner: %s\n", res.RPA.Banner)
		}
		if idx, ok := gameformats.RPAIndexFromFile(path); ok {
			fmt.Fprintf(&b, "index_files: %d\n", idx.TotalFiles)
			fmt.Fprintf(&b, "index_entries: %d\n", len(idx.Entries))
			exts := make([]string, 0, len(idx.ByExt))
			for e := range idx.ByExt {
				exts = append(exts, e)
			}
			sort.Strings(exts)
			for _, e := range exts {
				fmt.Fprintf(&b, "  .%s ×%d\n", e, idx.ByExt[e])
			}
		}
		title = "Ren'Py archive (.rpa)"
	case res.Kind == gameformats.KindICNS && res.ICNS != nil:
		fmt.Fprintf(&b, "icns_total_size: %d\n", res.ICNS.TotalSize)
		fmt.Fprintf(&b, "icns_entries: %d\n", len(res.ICNS.Entries))
		for _, en := range res.ICNS.Entries {
			fmt.Fprintf(&b, "  %s %d bytes\n", en.Type, en.Size)
		}
		title = "Apple icon (.icns)"
	}
	if err := os.WriteFile(filepath.Join(tempDir, "artifact.txt"), []byte(b.String()), 0o644); err != nil {
		os.RemoveAll(tempDir)
		return "", &LoaderError{Op: "game_artifact", Path: path, err: err}
	}
	reason := "Recognised game artifact: " + string(res.Kind)
	e.muAddFinding(types.ArtifactFinding{
		Title:       title,
		Path:        path,
		Severity:    types.SeverityInfo,
		Reason:      reason,
		Description: strings.TrimSpace(b.String()),
	})
	return tempDir, nil
}

// muAddFinding appends under the same lock resetState uses for Findings.
func (e *Extractor) muAddFinding(f types.ArtifactFinding) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	e.Findings = append(e.Findings, f)
}
