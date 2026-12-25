package pipeline

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Legacy Ren'Py Android builds do not ship the game as a plain assets/
// tree: the packager writes assets/private.mp3, which by magic bytes is a
// tar (or zip / tar.gz) archive of the game/renpy data, named .mp3 only so
// aapt leaves it uncompressed. At runtime org.renpy.android unpacks it with
// jtar. To a scanner that trusts the extension this looks like an oversized
// media asset that blows the recovery budget and forces partial coverage;
// to one that trusts magic bytes it is a known distribution container.
//
// The helpers below classify that layout by validated container structure
// plus Ren'Py runtime/game-data evidence, list entries by header/directory
// only (bodies are never unpacked into code recovery), and let the caller
// skip the file without a budgeted recovery issue. An archive carrying
// .dex/.apk entries is never classified this way: Android code payloads
// inside a disguised archive stay recovery candidates.

const (
	knownAssetArchiveMaxEntries   = 65536
	knownAssetArchiveMaxScanBytes = 512 << 20
	knownAssetArchiveSampleCount  = 8
)

type disguisedArchiveProbe struct {
	format         string
	entries        int
	truncated      bool
	sample         []string
	hasAndroidCode bool // .dex/.apk entry
	hasNativeEntry bool // .so entry
	gameData       bool // Ren'Py game-tree entry shapes
	valid          bool
}

func (p *disguisedArchiveProbe) noteEntry(name string) {
	p.entries++
	if len(p.sample) < knownAssetArchiveSampleCount {
		p.sample = append(p.sample, name)
	}
	clean := strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "./")
	lower := strings.ToLower(clean)
	switch {
	case strings.HasSuffix(lower, ".dex"), strings.HasSuffix(lower, ".apk"):
		p.hasAndroidCode = true
	case strings.HasSuffix(lower, ".so"):
		p.hasNativeEntry = true
	}
	if strings.HasPrefix(lower, "game/") || strings.HasPrefix(lower, "renpy/") ||
		strings.HasSuffix(lower, ".rpa") || strings.HasSuffix(lower, ".rpy") ||
		strings.HasSuffix(lower, ".rpym") || strings.HasSuffix(lower, ".rpyc") ||
		strings.HasSuffix(lower, ".rpymc") {
		p.gameData = true
	}
}

// validTarHeader verifies the first 512-byte tar header: ustar magic, or
// the header checksum (v7 tars carry no magic).
func validTarHeader(block []byte) bool {
	if len(block) < 512 {
		return false
	}
	if bytes.Equal(block[257:262], []byte("ustar")) {
		return true
	}
	stored := strings.Trim(string(block[148:156]), "\x00 ")
	var want int64
	for _, c := range stored {
		if c < '0' || c > '7' {
			return false
		}
		want = want*8 + int64(c-'0')
	}
	var sum int64
	for i, b := range block[:512] {
		if i >= 148 && i < 156 {
			sum += ' '
		} else {
			sum += int64(b)
		}
	}
	return want == sum && want != 0
}

func probeTarStream(r io.Reader) disguisedArchiveProbe {
	probe := disguisedArchiveProbe{format: "tar", valid: true}
	tr := tar.NewReader(r)
	var scanned int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return disguisedArchiveProbe{format: "tar", truncated: true}
		}
		probe.noteEntry(hdr.Name)
		if hdr.Size < 0 || scanned+hdr.Size > knownAssetArchiveMaxScanBytes {
			probe.truncated = true
			break
		}
		scanned += hdr.Size
		if hdr.Size > 0 {
			if _, err := io.CopyN(io.Discard, tr, hdr.Size); err != nil && err != io.EOF {
				probe.truncated = true
				break
			}
		}
		if probe.entries >= knownAssetArchiveMaxEntries {
			probe.truncated = true
			break
		}
	}
	return probe
}

func probeZipArchive(file *os.File, size int64) disguisedArchiveProbe {
	archive, err := zip.NewReader(file, size)
	if err != nil {
		return disguisedArchiveProbe{format: "zip"}
	}
	probe := disguisedArchiveProbe{format: "zip", valid: true}
	if len(archive.File) > knownAssetArchiveMaxEntries {
		probe.truncated = true
		return probe
	}
	for _, entry := range archive.File {
		probe.noteEntry(entry.Name)
	}
	return probe
}

// probeDisguisedArchive validates the container at the start of file by
// magic bytes and, for tar/zip candidates, by listing its entries. The
// file offset is restored to 0 before returning.
func probeDisguisedArchive(file *os.File, size int64) disguisedArchiveProbe {
	if file == nil || size < 4 {
		return disguisedArchiveProbe{}
	}
	defer func() { _, _ = file.Seek(0, io.SeekStart) }()
	var headBuf [512]byte
	n, _ := file.ReadAt(headBuf[:], 0)
	head := headBuf[:n]
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")) || bytes.HasPrefix(head, []byte("PK\x05\x06")):
		return probeZipArchive(file, size)
	case n >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return disguisedArchiveProbe{}
		}
		gz, err := gzip.NewReader(file)
		if err != nil {
			return disguisedArchiveProbe{}
		}
		defer gz.Close()
		probe := probeTarStream(gz)
		probe.format = "tar.gz"
		return probe
	case n >= 512 && validTarHeader(head):
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return disguisedArchiveProbe{}
		}
		return probeTarStream(file)
	}
	return disguisedArchiveProbe{}
}

// isKnownRenPyAssetArchive decides whether a probed disguised archive is
// the classic Ren'Py Android asset container: media-named (private.mp3 &
// friends), a validated tar/zip with a complete bounded listing, no
// Android-code entries, and either Ren'Py runtime evidence in the APK
// (org.renpy.android / the jtar unpacker) or — for the canonical
// private.mp3 name — Ren'Py game-data entry shapes inside.
func isKnownRenPyAssetArchive(rel string, probe disguisedArchiveProbe, renpyEvidence []string) bool {
	if !probe.valid || probe.entries == 0 || probe.truncated || probe.hasAndroidCode {
		return false
	}
	slash := strings.ReplaceAll(rel, "\\", "/")
	base := path.Base(slash)
	lowerBase := strings.ToLower(base)
	ext := mediaExtensionOf(slash)
	mediaNamed := isMediaExtension(ext) || ext == ".zip" || strings.HasPrefix(lowerBase, "private.")
	if !mediaNamed {
		return false
	}
	if len(renpyEvidence) > 0 {
		return true
	}
	return probe.gameData && strings.HasPrefix(lowerBase, "private.")
}

func classifyKnownAssetArchive(rel string, file *os.File, size int64, renpyEvidence []string) (types.KnownAssetArchive, bool) {
	probe := probeDisguisedArchive(file, size)
	if !isKnownRenPyAssetArchive(rel, probe, renpyEvidence) {
		return types.KnownAssetArchive{}, false
	}
	evidence := append([]string(nil), renpyEvidence...)
	if probe.gameData {
		evidence = append(evidence, "archive entries contain Ren'Py game data (game/, .rpa/.rpy)")
	}
	if probe.hasNativeEntry {
		evidence = append(evidence, "archive contains .so entries; listed by header only, not deep-scanned")
	}
	return types.KnownAssetArchive{
		Path:      strings.ReplaceAll(rel, "\\", "/"),
		Format:    probe.format,
		Size:      size,
		Entries:   probe.entries,
		Truncated: probe.truncated,
		RenPy:     true,
		Evidence:  evidence,
		Sample:    probe.sample,
	}, true
}

// renPyRuntimeEvidenceOnDisk looks for the Ren'Py Android runtime and the
// jtar unpacker among the extracted smali roots of an APK.
func renPyRuntimeEvidenceOnDisk(root string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var evidence []string
	add := func(label string) {
		if !seen[label] {
			seen[label] = true
			evidence = append(evidence, label)
		}
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name != "smali" && !strings.HasPrefix(name, "smali_") && !strings.HasPrefix(name, "smali-") {
			continue
		}
		if st, err := os.Stat(filepath.Join(root, name, "org", "renpy", "android")); err == nil && st.IsDir() {
			add("org.renpy.android runtime classes present")
		}
		if st, err := os.Stat(filepath.Join(root, name, "org", "kamranzafar", "jtar")); err == nil && st.IsDir() {
			add("org.kamranzafar.jtar unpacker present")
		}
	}
	sort.Strings(evidence)
	return evidence
}

func renPyRuntimeEvidenceInResult(result *types.AnalysisResult) []string {
	if result == nil {
		return nil
	}
	seen := make(map[string]bool)
	var evidence []string
	for p := range result.Files {
		lower := strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
		switch {
		case strings.Contains(lower, "org/renpy/android/"):
			if !seen["org.renpy.android runtime classes present"] {
				seen["org.renpy.android runtime classes present"] = true
				evidence = append(evidence, "org.renpy.android runtime classes present")
			}
		case strings.Contains(lower, "org/kamranzafar/jtar/"):
			if !seen["org.kamranzafar.jtar unpacker present"] {
				seen["org.kamranzafar.jtar unpacker present"] = true
				evidence = append(evidence, "org.kamranzafar.jtar unpacker present")
			}
		}
	}
	sort.Strings(evidence)
	return evidence
}

func mergeRenPyEvidence(groups ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, group := range groups {
		for _, label := range group {
			if !seen[label] {
				seen[label] = true
				out = append(out, label)
			}
		}
	}
	sort.Strings(out)
	return out
}

func isKnownAssetArchiveCandidate(rel string, renpyEvidence []string) bool {
	slash := strings.ReplaceAll(rel, "\\", "/")
	base := strings.ToLower(path.Base(slash))
	if strings.HasPrefix(base, "private.") {
		return true
	}
	if len(renpyEvidence) == 0 {
		return false
	}
	return isMediaExtension(mediaExtensionOf(slash))
}

// discoverKnownAssetArchives scans the extracted assets tree for media-named
// files that are validated Ren'Py asset archives (see classify...). It is
// the recording counterpart of the skip in readEmbeddedAssets: the same
// predicate suppresses the recovery-budget issue and produces the visible
// classification.
func discoverKnownAssetArchives(root string, result *types.AnalysisResult) []types.KnownAssetArchive {
	evidence := mergeRenPyEvidence(renPyRuntimeEvidenceOnDisk(root), renPyRuntimeEvidenceInResult(result))
	assetsRoot := filepath.Join(root, "assets")
	var out []types.KnownAssetArchive
	_ = filepath.WalkDir(assetsRoot, func(filePath string, entry fs.DirEntry, err error) error {
		if err != nil || entry == nil || entry.IsDir() || !entry.Type().IsRegular() {
			return nil
		}
		rel, relErr := filepath.Rel(root, filePath)
		if relErr != nil {
			return nil
		}
		slash := filepath.ToSlash(rel)
		if !isKnownAssetArchiveCandidate(slash, evidence) {
			return nil
		}
		file, openErr := os.Open(filePath)
		if openErr != nil {
			return nil
		}
		defer file.Close()
		info, statErr := file.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			return nil
		}
		if record, ok := classifyKnownAssetArchive(slash, file, info.Size(), evidence); ok {
			out = append(out, record)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

const renPyAssetArchiveRule = "android.asset.renpy_archive"

// renPyAssetArchiveFindings surfaces each classified Ren'Py asset archive
// as neutral inventory: the report explains the media disguise instead of
// leaving a silent recovery-budget gap. KindInventory/info keeps it out of
// every risk score.
func renPyAssetArchiveFindings(result *types.AnalysisResult) []finding.Finding {
	if result == nil || result.CodeRecovery == nil {
		return nil
	}
	var items []finding.Finding
	for _, archive := range result.CodeRecovery.KnownAssetArchives {
		sample := strings.Join(archive.Sample, ", ")
		if sample == "" {
			sample = "none listed"
		}
		description := fmt.Sprintf("%s is not a media file: its leading bytes are a validated %s archive (%d bytes, %d entries listed; first entries: %s). Legacy Ren'Py Android builds store the game tree this way under a .mp3 name so aapt does not recompress it, and the Ren'Py runtime (org.renpy.android, unpacked with jtar) extracts it on first run. Evidence: %s.",
			archive.Path, archive.Format, archive.Size, archive.Entries, sample, strings.Join(archive.Evidence, "; "))
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: renPyAssetArchiveRule, Detector: "apk_asset_inventory", Kind: finding.KindInventory,
			Category: string(types.CategoryResource), Title: "Ren'Py asset archive stored under a media name",
			Description: description, Severity: "info", Confidence: 0.95,
			EvidenceType: "asset_archive_listing", Evidence: description,
			Location: finding.Location{File: archive.Path},
		})
		item.Explanation = &finding.Explanation{Status: "observation", Summary: description,
			Limitations: []string{"Entries were listed by tar header / ZIP directory only; archive file bodies were not unpacked into code recovery, so script and data contents inside the archive are inventoried, not deep-scanned. The bounded listing found no .dex/.apk entries."}}
		items = append(items, item)
	}
	return items
}
