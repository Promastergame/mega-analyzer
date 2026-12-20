package pipeline

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/apkzip"
	"mega-analyzer/pkg/internal/types"
)

type embeddedAPKContent struct {
	dex    []embeddedCodePayload
	native []embeddedCodePayload
	assets map[string][]byte
	// resources contains the compiled Android resource table. It is kept
	// separate from assets because metadata-directed asset recovery must only
	// consume paths under assets/.
	resources      []byte
	resourceFiles  map[string][]byte
	resourceIssues []types.CodeRecoveryIssue
	signers        [][]byte
	manifest       []byte
	archive        *types.APKArchiveInfo
}

func embeddedSignerDigests(data []byte) [][]byte {
	ders, err := apkloader.PKCS7CertificatesDER(data)
	if err != nil {
		return nil
	}
	var digests [][]byte
	for _, der := range ders {
		if len(digests) >= 8 {
			break
		}
		sum := sha256.Sum256(der)
		digests = append(digests, append([]byte(nil), sum[:]...))
	}
	return digests
}

func readEmbeddedAPK(data []byte) (*embeddedAPKContent, error) {
	return readEmbeddedAPKBudget(data, embeddedCodeMaxBytes, 64<<20, 1024)
}

// readEmbeddedAPKAsset is used for a complete APK stored as an asset (the
// common dropper path is assets/base.apk).  A complete payload may contain
// dozens of DEX files and thousands of resource entries, so it needs a larger
// bounded container budget than an individual recovered image.  The per-DEX,
// per-native-image and recursive scan limits remain unchanged downstream.
func readEmbeddedAPKAsset(data []byte) (*embeddedAPKContent, error) {
	return readEmbeddedAPKBudget(data, embeddedAPKAssetMaxBytes, embeddedAPKAssetMaxExpandedBytes, embeddedAPKAssetMaxEntries)
}

// readEmbeddedAPKBudget parses an embedded APK under explicit byte and
// entry caps. Decrypted matryoshka payloads get larger budgets.
func readEmbeddedAPKBudget(data []byte, maxBytes, maxExpandedBytes int64, maxEntries int) (*embeddedAPKContent, error) {
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("embedded APK byte budget exceeded (cap %d)", maxBytes)
	}
	archive, err := apkzip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil && archive == nil {
		return nil, err
	}
	if len(archive.File) > maxEntries {
		return nil, fmt.Errorf("embedded APK entry budget exceeded")
	}
	content := &embeddedAPKContent{assets: make(map[string][]byte), resourceFiles: make(map[string][]byte), archive: apkloader.InspectRecoveredAPKEntries(archive)}
	seenNames := make(map[string]bool)
	total := int64(0)
	resourceFileBudgetReported := false
	for _, file := range archive.File {
		name := strings.ReplaceAll(file.Name, "\\", "/")
		// Entries are only ever read into memory here — nothing is written to
		// disk from this map — so one malformed or duplicate entry name in an
		// attacker-controlled archive must not kill the whole payload scan
		// (observed: offline-recovered second stage with a mangled entry).
		// Skip the entry and keep the APK scan alive.
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, ":") || name == ".." || strings.HasPrefix(name, "../") || path.Clean(name) != strings.TrimSuffix(name, "/") || file.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if seenNames[name] {
			continue
		}
		seenNames[name] = true
		if file.FileInfo().IsDir() {
			continue
		}
		isDEX := strings.HasSuffix(strings.ToLower(name), ".dex")
		isAsset := strings.HasPrefix(name, "assets/")
		isNative := strings.HasPrefix(name, "lib/") && strings.HasSuffix(strings.ToLower(name), ".so")
		isResources := name == "resources.arsc"
		isStringXML := isEmbeddedStringResourceXML(name)
		isOptionalResource := isResources || isStringXML
		resourceIssue := func(reason string) {
			content.resourceIssues = append(content.resourceIssues, types.CodeRecoveryIssue{Source: name, Reason: reason + "; resource coverage is incomplete"})
		}
		upper := strings.ToUpper(name)
		isCert := strings.HasPrefix(upper, "META-INF/") && (strings.HasSuffix(upper, ".RSA") || strings.HasSuffix(upper, ".DSA") || strings.HasSuffix(upper, ".EC"))
		if !isDEX && !isAsset && !isNative && !isCert && !isResources && !isStringXML && name != "AndroidManifest.xml" {
			continue
		}
		// These optional text views must not consume the code container's
		// budget after their inventory is full. In particular, do not inflate
		// and discard dozens of additional locale files before later DEX files.
		if isStringXML && len(content.resourceFiles) >= embeddedAPKStringXMLMaxFiles {
			if !resourceFileBudgetReported {
				resourceIssue("embedded resource XML file count budget exceeded; additional values XML files were skipped")
				resourceFileBudgetReported = true
			}
			continue
		}
		entryLimit := maxBytes
		isManifest := name == "AndroidManifest.xml"
		if (isManifest || isResources) && entryLimit > 64<<20 {
			entryLimit = 64 << 20
		}
		if isStringXML && entryLimit > embeddedAPKStringXMLMaxBytes {
			entryLimit = embeddedAPKStringXMLMaxBytes
		}
		remainingExpanded := maxExpandedBytes - total
		if remainingExpanded <= 0 {
			if isOptionalResource && file.UncompressedSize64 != 0 {
				resourceIssue("embedded resource expansion budget exceeded; resource was skipped")
				continue
			}
			if file.UncompressedSize64 != 0 {
				return nil, fmt.Errorf("embedded APK expansion budget exceeded")
			}
			continue
		}
		// Every recovery path must charge the same expansion budget. A
		// structurally valid manifest is not permission to exceed that cap.
		recoverManifest := func() (bool, error) {
			if !isManifest {
				return false, nil
			}
			body, ok := apkloader.RecoverManifestEntry(file, bytes.NewReader(data))
			if !ok {
				return false, nil
			}
			if int64(len(body)) > entryLimit || int64(len(body)) > remainingExpanded {
				return false, fmt.Errorf("embedded APK expansion budget exceeded")
			}
			content.manifest = body
			total += int64(len(body))
			return true, nil
		}
		if file.UncompressedSize64 > uint64(entryLimit) || file.UncompressedSize64 > uint64(remainingExpanded) {
			if isOptionalResource {
				resourceIssue("embedded resource byte or expansion budget exceeded; resource was skipped")
				continue
			}
			if isManifest {
				if _, recoveryErr := recoverManifest(); recoveryErr != nil {
					return nil, recoveryErr
				}
				continue
			}
			return nil, fmt.Errorf("embedded APK expansion budget exceeded")
		}
		reader, openErr := file.Open()
		if openErr != nil {
			if isOptionalResource {
				resourceIssue("embedded resource could not be opened")
				continue
			}
			if _, recoveryErr := recoverManifest(); recoveryErr != nil {
				return nil, recoveryErr
			}
			// One unreadable entry (unsupported method, damaged stream) must
			// not kill the whole recovered APK: the observed dropper container
			// had 1063 valid entries. Skip it and keep the container scan alive.
			continue
		}
		// The read cap follows the caller's budget, not the 16 MiB embedded
		// default: decrypted containers legitimately carry oversized entries —
		// the staged installer's AndroidManifest.xml is a 51 MB AXML bomb
		// (declared-size unknown chunks), the same anti-parser trick as the
		// outer manifest.
		readLimit := min(entryLimit, remainingExpanded)
		body, readErr := io.ReadAll(io.LimitReader(reader, readLimit+1))
		closeErr := reader.Close()
		if isOptionalResource {
			// Charge bytes actually inflated, including a damaged optional
			// resource; a skipped header above contributes no expanded bytes.
			total += int64(len(body))
			if readErr != nil || closeErr != nil || int64(len(body)) > readLimit {
				if int64(len(body)) > readLimit {
					resourceIssue("embedded resource byte or expansion budget exceeded while reading; resource was skipped")
				} else {
					resourceIssue("embedded resource could not be fully read or CRC-verified")
				}
				continue
			}
		}
		if readErr != nil || closeErr != nil || int64(len(body)) > readLimit {
			recovered, recoveryErr := recoverManifest()
			if recoveryErr != nil {
				return nil, recoveryErr
			}
			if !recovered && int64(len(body)) > readLimit {
				return nil, fmt.Errorf("embedded APK expansion budget exceeded")
			}
			continue
		}
		if !isOptionalResource {
			total += int64(len(body))
		}
		switch {
		case isDEX:
			if !validateEmbeddedDEX(body) {
				// packed or truncated .dex — skip but keep the APK scan alive
				continue
			}
			content.dex = append(content.dex, embeddedCodePayload{kind: "dex", data: body, source: name, algorithm: "verified DEX from CRC-checked embedded APK"})
		case isAsset:
			content.assets[name] = body
		case isResources:
			content.resources = body
		case isStringXML:
			content.resourceFiles[name] = body
		case isNative:
			if !validEmbeddedELF(body) {
				// packed or obfuscated .so — skip but keep the APK scan alive
				continue
			}
			content.native = append(content.native, embeddedCodePayload{kind: "elf", data: body, source: name, algorithm: "verified native ELF from CRC-checked embedded APK"})
		case isCert:
			content.signers = append(content.signers, embeddedSignerDigests(body)...)
		case name == "AndroidManifest.xml":
			content.manifest = body
		}
	}
	if len(content.dex) == 0 || len(content.manifest) == 0 {
		return nil, fmt.Errorf("embedded archive is not an APK with code and manifest")
	}
	return content, nil
}

func embeddedAPKHasCode(data []byte) bool {
	_, err := readEmbeddedAPK(data)
	return err == nil
}

const embeddedAssetMaxFiles = 256

// isUnityGameAsset reports Unity serialized game data (scenes, textures,
// shared assets) that the embedded-code recovery walk must skip silently:
// these are megabytes of game content, not candidate code containers, and
// counting them against the recovery budget only manufactures a spurious
// "partial coverage" issue on every Unity title.
func isUnityGameAsset(name string) bool {
	lower := strings.ToLower(strings.ReplaceAll(name, "\\", "/"))
	if strings.Contains(lower, "assets/bin/data/") {
		return true
	}
	base := path.Base(lower)
	if strings.HasSuffix(base, ".unity3d") || base == "resources.resource" {
		return true
	}
	for _, prefix := range []string{"sharedassets", "level"} {
		if !strings.HasPrefix(base, prefix) {
			continue
		}
		rest := base[len(prefix):]
		digits := 0
		for digits < len(rest) && rest[digits] >= '0' && rest[digits] <= '9' {
			digits++
		}
		if digits == 0 {
			continue
		}
		switch rest[digits:] {
		case "", ".assets", ".assets.ress", ".ress", ".resS":
			return true
		}
	}
	return false
}

func readEmbeddedAssets(root string) (map[string][]byte, []types.HighEntropyAsset, []types.CodeRecoveryIssue) {
	assets := make(map[string][]byte)
	var highEntropy []types.HighEntropyAsset
	var issues []types.CodeRecoveryIssue
	total, files := 0, 0
	mediaProbeBudget := int64(embeddedAssetTotalMaxBytes)
	renpyEvidence := renPyRuntimeEvidenceOnDisk(root)
	_ = walkRecoveryAssets(filepath.Join(root, "assets"), func(filePath string, entry os.DirEntry, err error) error {
		rel, _ := filepath.Rel(root, filePath)
		name := filepath.ToSlash(rel)
		issue := func(reason string) {
			issues = append(issues, types.CodeRecoveryIssue{Source: name, Reason: reason})
		}
		if err != nil {
			if err == errEmbeddedAssetInventoryBudget {
				issue("embedded asset priority inventory budget exceeded; additional paths were not inspected")
			} else if !os.IsNotExist(err) {
				issue("embedded asset inventory could not be read")
			}
			return filepath.SkipAll
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		if isUnityGameAsset(name) {
			return nil
		}
		original, statErr := entry.Info()
		if statErr != nil || !original.Mode().IsRegular() {
			issue("embedded asset is unavailable or is not a regular file")
			return nil
		}
		file, openErr := os.Open(filePath)
		if openErr != nil {
			issue("embedded asset could not be opened")
			return nil
		}
		defer file.Close()
		info, statErr := file.Stat()
		if statErr != nil || !info.Mode().IsRegular() || !os.SameFile(original, info) {
			issue("embedded asset is unavailable or is not a regular file")
			return nil
		}
		size := info.Size()
		ext := mediaExtensionOf(name)
		if size <= mediaProbeBudget {
			// Ordinary media (audio effects, images — including WebP data
			// under .png names — encrypted RPG Maker media) is not a code
			// candidate: skip it before it can consume the recovery
			// inventory below and manufacture partial coverage. Keep the
			// full signature check bounded even for many media files that
			// contain executable-looking bytes and fail the media gate.
			var head [16]byte
			headLen := min(int64(len(head)), size)
			n, _ := file.ReadAt(head[:headLen], 0)
			if mediaFormatOf(head[:n]) != "" {
				mediaProbeBudget -= size
				if ordinaryMediaResource(file, size, ext) {
					return nil
				}
			}
		}
		// Legacy Ren'Py Android assets (assets/private.mp3) are tar/zip
		// game archives under a media name. When container magic, the
		// bounded entry listing and Ren'Py runtime/game-data evidence
		// classify the file, record it as a known asset archive (the
		// caller re-derives the record) instead of letting its size
		// manufacture a spurious partial-coverage budget issue.
		if isKnownAssetArchiveCandidate(name, renpyEvidence) {
			if _, known := classifyKnownAssetArchive(name, file, size, renpyEvidence); known {
				return nil
			}
		}
		// Mixed animation bundles routinely contain more than 64 small JSON,
		// PNG and JPEG resources. Read and carve them under the unchanged
		// aggregate byte cap instead of declaring partial coverage early.
		if files >= embeddedAssetMaxFiles {
			issue("embedded asset inventory budget exceeded; additional assets were not inspected")
			return filepath.SkipAll
		}
		files++
		// Extensionless assets of 128 bytes and up get entropy-sampled. The
		// old 1 MiB threshold was itself the evasion lane: payload-sharding
		// droppers cut an encrypted payload into chunks far below it
		// (observed: 262 KB + 8 blocks of 213–1794 bytes).
		pseudoBinary := size >= 50<<10 && (ext == ".bin" || ext == ".onnx" || ext == ".tflite" || ext == ".dat" || ext == ".db" || ext == ".pak")
		if size >= 128 && (ext == "" || pseudoBinary) {
			if sample, ok := sampleHighEntropyAsset(file, name, size); ok {
				var head [64]byte
				_, _ = file.ReadAt(head[:], 0)
				// ONNX protobuf has no universal magic: inventory is an opacity
				// observation, never a claim that a model is fake or malicious.
				structured := hasKnownMagic(head[:]) || bytes.HasPrefix(head[:], []byte("SQLite format 3\x00")) || bytes.Equal(head[4:8], []byte("TFL3"))
				// A compressed ZIP tail may have lower entropy than the body.
				// Retain the conservative 7.0 sampling floor; this is inventory,
				// not a claim that an opaque model/database contains code.
				if !pseudoBinary || !structured {
					highEntropy = append(highEntropy, sample)
				}
			}
		}
		assetLimit := int64(embeddedCodeMaxBytes)
		if strings.EqualFold(filepath.Ext(name), ".apk") {
			assetLimit = embeddedAPKAssetMaxBytes
		}
		if size > assetLimit {
			issue(fmt.Sprintf("embedded asset exceeds the recovery read budget (%d bytes, %d bytes available)", size, assetLimit))
			return nil
		}
		remainingAssetBudget := int64(embeddedAssetTotalMaxBytes - total)
		if remainingAssetBudget <= 0 || size > remainingAssetBudget {
			issue(fmt.Sprintf("embedded asset inventory byte budget exceeded (%d bytes, %d bytes available)", size, remainingAssetBudget))
			return filepath.SkipAll
		}
		limit := min(assetLimit, remainingAssetBudget)
		data, readErr := io.ReadAll(io.LimitReader(file, limit+1))
		if readErr != nil || int64(len(data)) != size {
			issue("embedded asset could not be read at its reported size")
			return nil
		}
		assets[name] = data
		total += len(data)
		return nil
	})
	return assets, highEntropy, issues
}

func sampleHighEntropyAsset(file io.ReaderAt, name string, size int64) (types.HighEntropyAsset, bool) {
	const window = 32 << 10
	// 7.0 matches the opaque-asset cluster rule; the old 7.8 floor dropped
	// sharded payload chunks whose entropy sits just under it.
	const minimumEntropy = 7.0
	// Files smaller than the sampling window are read whole — sharded payload
	// chunks are often only a few hundred bytes.
	if size < int64(window) {
		block := make([]byte, size)
		if _, err := file.ReadAt(block, 0); err != nil || size == 0 {
			return types.HighEntropyAsset{}, false
		}
		minimum := shannonEntropy(block)
		if minimum < minimumEntropy {
			return types.HighEntropyAsset{}, false
		}
		return types.HighEntropyAsset{Path: name, Size: size, SampleBytes: int(size), MinEntropy: minimum}, true
	}
	var block [window]byte
	minimum := 8.0
	for _, offset := range []int64{0, (size - window) / 2, size - window} {
		if _, err := file.ReadAt(block[:], offset); err != nil {
			return types.HighEntropyAsset{}, false
		}
		minimum = min(minimum, shannonEntropy(block[:]))
		if minimum < minimumEntropy {
			return types.HighEntropyAsset{}, false
		}
	}
	return types.HighEntropyAsset{Path: name, Size: size, SampleBytes: 3 * window, MinEntropy: minimum}, true
}

func readEmbeddedSigners(root string) [][]byte {
	var digests [][]byte
	for _, directory := range []string{"META-INF", "original/META-INF"} {
		entries, err := os.ReadDir(filepath.Join(root, directory))
		if err != nil {
			continue
		}
		for _, entry := range entries {
			name := strings.ToUpper(entry.Name())
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || (!strings.HasSuffix(name, ".RSA") && !strings.HasSuffix(name, ".DSA") && !strings.HasSuffix(name, ".EC")) {
				continue
			}
			data, readErr := readEmbeddedCodeFile(filepath.Join(root, directory, entry.Name()), 8<<20)
			if readErr == nil {
				digests = append(digests, embeddedSignerDigests(data)...)
				if len(digests) >= 8 {
					return digests[:8]
				}
			}
		}
	}
	return digests
}
