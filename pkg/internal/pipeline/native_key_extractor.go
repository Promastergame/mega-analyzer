// native_key_extractor.go — crypto key candidates harvested from native libraries.
//
// The smali decryptor derives its key by evaluating Java key-builder methods.
// JNI-based loaders keep the key material in lib/<abi>/*.so instead, so there
// is no smali chain to evaluate. This module collects bounded candidates from
// the native libraries — hex string literals and raw key-sized data windows —
// and probes the encrypted asset with each one, alone, XOR-combined in pairs,
// and as concatenated 16-byte halves.
//
// Every candidate is first screened by decrypting a single block and matching
// a container magic (see cbcScreen), so the search stays cheap even on large
// assets. A candidate only counts when the plaintext passes PKCS#7 padding and
// executable-container validation (see probeAndDecrypt), so unrelated
// high-entropy bytes never become a finding.
package pipeline

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/types"
	"mega-analyzer/pkg/logger"
)

const (
	// nativeKeyMaxAttempts bounds the full decryptions per asset; a full
	// decrypt only happens after a first-block screen hit.
	nativeKeyMaxAttempts = 100
	// nativeKeyMaxScreens bounds the single-block screens per asset. Pairing
	// every 16-byte window with every nearby window is quadratic, so this is
	// the cap that keeps a large .rodata affordable.
	nativeKeyMaxScreens = 250_000
	// nativeKeyMaxProbeBytes caps the total ciphertext decrypted per asset,
	// so large assets get proportionally fewer full probes.
	nativeKeyMaxProbeBytes = 512 << 20
	nativeKeyMaxLibBytes   = 32 << 20
	// nativeKeyMaxSectionBytes skips data sections too large to window-scan.
	nativeKeyMaxSectionBytes = 8 << 20
	// nativeKeyWindowStep is the alignment at which key bytes are looked for.
	nativeKeyWindowStep = 4
	// nativeKeyPairSpan bounds the distance between two 16-byte constants
	// treated as halves of one key. A loader copies both into one buffer, so
	// they sit close together in .rodata (observed: 0x70 bytes apart).
	nativeKeyPairSpan = 512
)

// nativeHexLiteral matches hex string literals; only AES-sized decodings are kept.
var nativeHexLiteral = regexp.MustCompile(`[0-9a-fA-F]{24,128}`)

// nativeKeySizes lists the AES key lengths, longest first.
var nativeKeySizes = []int{32, 24, 16}

type nativeKeyCandidate struct {
	key    []byte
	source string
	// offset locates a window inside its section, so halves of one key can be
	// paired by proximity. Zero for hex literals.
	offset uint64
	// literal marks a decoded hex string; only literals are XOR-paired.
	literal bool
}

// extractNativeKeys scans every native library under root and groups the
// key-sized candidates by key length. A key repeated across ABI copies of one
// library is kept once.
func extractNativeKeys(root string) map[int][]nativeKeyCandidate {
	groups := make(map[int][]nativeKeyCandidate)
	seen := make(map[string]bool)
	libraries := findNativeLibraries(root)
	for _, path := range libraries {
		libName, err := filepath.Rel(root, path)
		if err != nil {
			libName = filepath.Base(path)
		}
		libName = filepath.ToSlash(libName)
		candidates := extractHexStringKeys(path, libName)
		candidates = append(candidates, extractBinaryKeys(path, libName)...)
		for _, candidate := range candidates {
			if seen[string(candidate.key)] {
				continue
			}
			seen[string(candidate.key)] = true
			groups[len(candidate.key)] = append(groups[len(candidate.key)], candidate)
		}
	}
	logger.Debug("Native key extraction", "libraries", len(libraries), "distinct_candidates", len(seen))
	return groups
}

func findNativeLibraries(root string) []string {
	var paths []string
	// Standalone targets: a .so analyzed on its own sits in the root.
	if entries, err := os.ReadDir(root); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".so") {
				paths = append(paths, filepath.Join(root, entry.Name()))
			}
		}
	}
	// APK layout: lib/<abi>/*.so.
	libDir := filepath.Join(root, "lib")
	abis, err := os.ReadDir(libDir)
	if err != nil {
		return paths
	}
	for _, abi := range abis {
		if !abi.IsDir() {
			continue
		}
		entries, err := os.ReadDir(filepath.Join(libDir, abi.Name()))
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".so") {
				paths = append(paths, filepath.Join(libDir, abi.Name(), entry.Name()))
			}
		}
	}
	return paths
}

// extractHexStringKeys decodes hex string literals of AES key length.
func extractHexStringKeys(path, libName string) []nativeKeyCandidate {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > nativeKeyMaxLibBytes {
		return nil
	}
	var candidates []nativeKeyCandidate
	for _, match := range nativeHexLiteral.FindAll(data, -1) {
		key, err := hex.DecodeString(string(match))
		if err != nil {
			continue
		}
		switch len(key) {
		case 16, 24, 32:
			candidates = append(candidates, nativeKeyCandidate{key: key, source: libName + ":hex_literal", literal: true})
		}
	}
	return candidates
}

// extractBinaryKeys collects key-sized windows of .rodata/.data that look like
// raw key bytes: mostly outside printable ASCII (string tables are not) and
// not a constant fill.
func extractBinaryKeys(path, libName string) []nativeKeyCandidate {
	elfFile, err := elf.Open(path)
	if err != nil {
		return nil
	}
	defer elfFile.Close()
	var candidates []nativeKeyCandidate
	for _, section := range elfFile.Sections {
		if section.Name != ".rodata" && section.Name != ".data" {
			continue
		}
		data, err := section.Data()
		if err != nil || len(data) > nativeKeyMaxSectionBytes {
			continue
		}
		for _, size := range nativeKeySizes {
			// Every alignment is scanned: skipping past a matched window loses
			// a distinct key that starts inside it (observed: one half of a
			// split AES key hidden behind an unrelated neighbouring window).
			// Overlapping windows are cheap, since each is screened on one block.
			for start := 0; start+size <= len(data); start += nativeKeyWindowStep {
				window := data[start : start+size]
				if !looksLikeKeyBytes(window) {
					continue
				}
				candidates = append(candidates, nativeKeyCandidate{
					key:    bytes.Clone(window),
					source: libName + ":" + section.Name,
					offset: section.Addr + uint64(start),
				})
			}
		}
	}
	return candidates
}

// looksLikeKeyBytes reports whether at least half of the window is outside
// printable ASCII and it is not a constant fill. Random key bytes pass; C
// strings and zero- or 0xFF-filled padding do not.
func looksLikeKeyBytes(window []byte) bool {
	var seen [256]bool
	unique, opaque := 0, 0
	for _, b := range window {
		if b < 0x20 || b > 0x7e {
			opaque++
		}
		if !seen[b] {
			seen[b] = true
			unique++
		}
	}
	return opaque*2 >= len(window) && unique >= len(window)/2
}

// tryNativeKeyDecryption probes ciphertext with the candidates harvested from
// the native libraries. Every candidate is screened on its own first — a plain
// hardcoded key is the common case — then hex string literals are XOR-combined
// in pairs, the way loaders split one key across two constants, and finally
// 16-byte windows from the same section are concatenated in pairs, the way a
// loader assembles a key from two constants.
func (p *Pipeline) tryNativeKeyDecryption(root, assetPath string, ciphertext []byte) []embeddedCodePayload {
	if len(ciphertext) == 0 {
		return nil
	}
	groups := extractNativeKeys(root)
	var literals, windows []nativeKeyCandidate
	for _, size := range nativeKeySizes {
		for _, candidate := range groups[size] {
			if candidate.literal {
				literals = append(literals, candidate)
			} else {
				windows = append(windows, candidate)
			}
		}
	}
	if len(literals)+len(windows) == 0 {
		logger.Debug("Native key fallback: no candidates in native libraries", "asset", assetPath)
		return nil
	}
	// Large assets get fewer full probes so the decrypted volume stays bounded.
	budget := nativeKeyMaxAttempts
	if byBytes := nativeKeyMaxProbeBytes / len(ciphertext); byBytes < budget {
		budget = byBytes
	}
	attempts, screens := 0, 0
	// screen decrypts one block per admissible header layout and reports
	// whether a container magic appears; it rejects wrong keys without
	// touching the rest of the asset.
	screen := func(key []byte) bool {
		if screens >= nativeKeyMaxScreens {
			return false
		}
		screens++
		block, err := aes.NewCipher(key)
		return err == nil && cbcScreen(block, ciphertext, nil)
	}
	accept := func(key []byte, derivation string) []embeddedCodePayload {
		if attempts >= budget {
			return nil
		}
		attempts++
		decrypted, kind, _ := probeAndDecrypt(key, "AES/CBC/PKCS5Padding", ciphertext, nil)
		if decrypted == nil {
			return nil
		}
		logger.Info("Native key fallback decrypted a payload", "derivation", derivation, "kind", kind, "asset", assetPath)
		payloads, issues := decryptedCodePayloads(decrypted, assetPath+" (AES-decrypted, "+derivation+")",
			"AES/CBC/PKCS5Padding; "+derivation)
		for _, issue := range issues {
			p.recordCodeRecoveryIssue(issue.Source, issue.Reason, strings.Contains(issue.Reason, "budget"))
		}
		if len(payloads) == 0 {
			return nil
		}
		p.codeRecoverySummary().DecryptedPayloads++
		p.result.ArtifactFindings = append(p.result.ArtifactFindings, types.ArtifactFinding{
			Path:     assetPath,
			Severity: types.SeverityHigh,
			Reason:   fmt.Sprintf("Decrypted embedded payload (AES/CBC/PKCS5Padding, %s): inner %s of %d bytes", derivation, kind, len(decrypted)),
			Payload:  fmt.Sprintf("magic=%s size=%d sha256=%x", kind, len(decrypted), sha256.Sum256(decrypted)),
			Stages: []string{
				"engine: native key extraction fallback (bounded static probe)",
				// assetPath is the asset actually probed; the target stage
				// remaps the report location, so it must match Path.
				"target: " + assetPath,
			},
		})
		return payloads
	}
	logger.Debug("Native key fallback: probing asset", "literals", len(literals), "windows", len(windows), "budget", budget, "asset", assetPath)

	tryEach := func(candidates []nativeKeyCandidate) []embeddedCodePayload {
		for _, candidate := range candidates {
			if !screen(candidate.key) {
				continue
			}
			if payloads := accept(candidate.key, "key from "+candidate.source); payloads != nil {
				return payloads
			}
		}
		return nil
	}
	if payloads := tryEach(literals); payloads != nil {
		return payloads
	}
	if payloads := tryEach(windows); payloads != nil {
		return payloads
	}
	for i := 0; i < len(literals); i++ {
		for j := i + 1; j < len(literals); j++ {
			if len(literals[i].key) != len(literals[j].key) {
				continue
			}
			combined := xorBytes(literals[i].key, literals[j].key)
			if !screen(combined) {
				continue
			}
			derivation := fmt.Sprintf("XOR(%s, %s)", literals[i].source, literals[j].source)
			if payloads := accept(combined, derivation); payloads != nil {
				return payloads
			}
		}
	}
	payloads := tryConcatenatedHalves(windows, screen, accept)
	logger.Debug("Native key fallback finished", "attempts", attempts, "screens", screens, "recovered", payloads != nil, "asset", assetPath)
	return payloads
}

// tryConcatenatedHalves pairs 16-byte windows from the same library section
// that lie within nativeKeyPairSpan bytes of each other and tries both
// orders. ABI copies of one library share no address space, so windows are
// grouped by section source before offsets are compared.
func tryConcatenatedHalves(windows []nativeKeyCandidate, screen func([]byte) bool, accept func([]byte, string) []embeddedCodePayload) []embeddedCodePayload {
	bySource := make(map[string][]nativeKeyCandidate)
	for _, candidate := range windows {
		if len(candidate.key) == 16 {
			bySource[candidate.source] = append(bySource[candidate.source], candidate)
		}
	}
	sources := make([]string, 0, len(bySource))
	for source := range bySource {
		sources = append(sources, source)
	}
	sort.Strings(sources)
	for _, source := range sources {
		group := bySource[source]
		sort.Slice(group, func(i, j int) bool { return group[i].offset < group[j].offset })
		for i := 0; i < len(group); i++ {
			for j := i + 1; j < len(group) && group[j].offset-group[i].offset <= nativeKeyPairSpan; j++ {
				for _, pair := range [][2]nativeKeyCandidate{{group[i], group[j]}, {group[j], group[i]}} {
					combined := append(append([]byte(nil), pair[0].key...), pair[1].key...)
					if !screen(combined) {
						continue
					}
					derivation := fmt.Sprintf("concat(%s@0x%x, %s@0x%x)", pair[0].source, pair[0].offset, pair[1].source, pair[1].offset)
					if payloads := accept(combined, derivation); payloads != nil {
						return payloads
					}
				}
			}
		}
	}
	return nil
}

// xorBytes XORs two byte slices of equal length.
func xorBytes(a, b []byte) []byte {
	if len(a) != len(b) {
		return nil
	}
	result := make([]byte, len(a))
	for i := range a {
		result[i] = a[i] ^ b[i]
	}
	return result
}
