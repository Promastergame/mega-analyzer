package pipeline

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/types"
	"mega-analyzer/pkg/logger"
)

// Staged-asset stream recovery — second packer family.
//
// Observed in the wild (com.pwtia.dxjtz, a 1-class Application stub): the
// packer stores the next stage as an opaque asset whose bytes carry a
// per-byte transform of a GZIP image, and rebuilds it at runtime with a smali
// loop between DataInputStream.readByte and aput-byte:
//
//	xor-int/lit8  v, v, 82
//	add-int/lit16 v, v, -234
//	xor-int/lit16 v, v, 178
//	int-to-byte   v, v
//
// The stream layout is fixed: <skipBytes(24) header><int32 big-endian
// length><length transformed bytes → GZIP>. The inflate product is either a
// raw DEX image (fed straight into InMemoryDexClassLoader) or a
// DataOutputStream staging manifest — entry path, inline file bytes — whose
// payload included the dropper APK itself.
//
// All constants live in the stub's smali, so the transform is recovered
// statically: parse the loop, read the named asset, apply, decompress. No
// code execution, no device input, no disk artifacts.

const (
	streamMaxSmaliFiles    = 512
	streamMaxSmaliBytes    = 1 << 20
	streamMaxSkip          = 4096
	streamMaxManifestCount = 4096
	streamMaxEntries       = 256
)

var (
	// constStringRe captures smali string literals.
	constStringRe = regexp.MustCompile(`const-string v\d+, "(.+)"`)
	// skipBytesRe captures the header skip (DataInputStream.skipBytes).
	skipBytesRe = regexp.MustCompile(`skipBytes\((\d+)\)`)
	// streamOpRe captures one per-byte transform step with a literal operand.
	streamOpRe = regexp.MustCompile(`(?:xor-int/lit8|xor-int/lit16|add-int/lit8|add-int/lit16)\s+v\d+,\s*v\d+,\s+(-?\d+)`)
)

// recoverStagedAssetStreams parses app smali for the staged-asset reader
// signature and applies the recovered transform to the named assets offline.
// Returns executable payloads for the embedded-code queue; the staging
// manifests themselves are recorded as artifact findings.
func (p *Pipeline) recoverStagedAssetStreams() []embeddedCodePayload {
	if p.result == nil {
		return nil
	}
	root := p.result.TargetDir
	if root == "" {
		return nil
	}
	assets := map[string]string{}
	_ = filepath.WalkDir(filepath.Join(root, "assets"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(filepath.Join(root, "assets"), path)
		if rerr != nil {
			return nil
		}
		assets[filepath.ToSlash(rel)] = filepath.ToSlash(strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(path, root)), "/"))
		return nil
	})
	if len(assets) == 0 {
		return nil
	}

	seen := make(map[string]bool) // dedupe by asset rel path
	found := 0
	var out []embeddedCodePayload
	for _, m := range p.findStagedStreamReaders(assets) {
		assetPath, ok := assets[m.assetRel]
		if !ok || seen[m.assetRel] || found >= payloadRecoveryMaxFound {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, assetPath))
		if err != nil {
			continue
		}
		seen[m.assetRel] = true
		results := decodeStagedStream(data, m.skip, m.ops)
		for _, payload := range results.executables {
			found++
			kind := "apk"
			if bytes.HasPrefix(payload, []byte("dex\n")) || bytes.HasPrefix(payload, []byte("dey\n")) {
				kind = "dex"
			}
			p.recordStagedStreamPayload(assetPath, payload, results.entryCount, results.entryNames)
			out = append(out, embeddedCodePayload{
				data:      payload,
				kind:      kind,
				source:    assetPath + " (staged-stream-recovered)",
				algorithm: "staged-asset stream recovery (smali byte-transform + gzip)",
				decrypted: true,
			})
			if found >= payloadRecoveryMaxFound {
				break
			}
		}
		if found >= payloadRecoveryMaxFound {
			break
		}
	}
	if found > 0 {
		logger.Warn("offline payload recovery: staged-asset streams identified",
			"count", found)
	}
	return out
}

// stagedReader is a recovered signature: an asset plus the byte transform
// that turns its payload into a GZIP image.
type stagedReader struct {
	assetRel string
	skip     int
	ops      []streamOp
}

type streamOp struct {
	xor  bool
	k    int32
}

// findStagedStreamReaders scans in-memory app classes (SmaliMethod.Body keeps
// the raw smali lines, including opcode lines) for the reader signature. An
// asset name const-string, a skipBytes header skip, a readByte→aput-byte
// transform loop with literal operands and a stream consumer (GZIP /
// InMemoryDexClassLoader / DataInputStream) must co-locate in one method,
// and the named asset must exist under assets/.
func (p *Pipeline) findStagedStreamReaders(assets map[string]string) []stagedReader {
	// The asset name is not always a const-string of the reader method
	// itself — the observed stub passes it from onCreate into mqtxowml —
	// so the scan walks class by class: reader-signature methods first claim
	// asset names declared in their own body, then adopt unclaimed asset
	// names declared anywhere in the same class.
	var readers []stagedReader
	seenAsset := make(map[string]bool)
	paths := make([]string, 0, len(p.result.Files))
	for path := range p.result.Files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		fa := p.result.Files[path]
		if fa == nil || fa.SmaliClass == nil || !fa.IsAppCode {
			continue
		}
		type readerCandidate struct {
			ops  []streamOp
			skip int
		}
		var signature, anonymous []readerCandidate
		classAssets := make([]string, 0, 4)
		for i := range fa.SmaliClass.Methods {
			method := &fa.SmaliClass.Methods[i]
			// SmaliMethod.Body stays empty for in-memory DEX classes; the raw
			// opcode lines live in Instructions[].Raw (the parser's generic
			// instruction path). Fall back to Body for parsed smali files.
			bodyLines := make([]string, 0, len(method.Instructions))
			for _, ins := range method.Instructions {
				if ins.Raw != "" {
					bodyLines = append(bodyLines, ins.Raw)
				}
			}
			body := strings.Join(bodyLines, "\n")
			if body == "" {
				body = strings.Join(method.Body, "\n")
			}
			if len(body) == 0 {
				continue
			}
			var names []string
			for _, m := range constStringRe.FindAllStringSubmatch(body, -1) {
				name := m[1]
				if name == "" || name[0] == '/' || strings.ContainsAny(name, "\n\"") {
					continue
				}
				if _, ok := assets[name]; ok {
					names = append(names, name)
					classAssets = append(classAssets, name)
				}
			}
			if !strings.Contains(body, "GZIPInputStream") &&
				!strings.Contains(body, "InMemoryDexClassLoader") &&
				!strings.Contains(body, "DataInputStream") {
				continue
			}
			skip := -1
			if m := skipBytesRe.FindStringSubmatch(body); m != nil {
				skip, _ = strconv.Atoi(m[1])
			} else if idx := strings.Index(body, "skipBytes"); idx >= 0 {
				// In smali the header size lives in the const feeding the
				// invoke: const/16 v0, 0x18 / const/16 v0, 24 — take the last
				// constant assigned before the skipBytes call.
				constRe := regexp.MustCompile(`const(?:/\d+)? v\d+, (-?\d+|0x[0-9a-fA-F]+)`)
				skip = -1
				for _, cm := range constRe.FindAllStringSubmatch(body[:idx], -1) {
					if v, err := strconv.ParseInt(cm[1], 0, 32); err == nil {
						skip = int(v)
					}
				}
			}
			if skip < 0 || skip > streamMaxSkip {
				continue
			}
			ops := extractStreamOps(body)
			if len(ops) == 0 {
				continue
			}
			if len(names) > 0 {
				signature = append(signature, readerCandidate{ops: ops, skip: skip})
				for _, name := range names {
					if _, ok := assets[name]; ok && !seenAsset[name] {
						seenAsset[name] = true
						readers = append(readers, stagedReader{assetRel: name, skip: skip, ops: ops})
					}
				}
			} else {
				anonymous = append(anonymous, readerCandidate{ops: ops, skip: skip})
			}
		}
		// Anonymous readers adopt unclaimed class-level asset names in
		// declaration order.
		for _, c := range anonymous {
			for _, name := range classAssets {
				if _, ok := assets[name]; ok && !seenAsset[name] {
					seenAsset[name] = true
					readers = append(readers, stagedReader{assetRel: name, skip: c.skip, ops: c.ops})
					break
				}
			}
		}
	}
	return readers
}

// extractStreamOps captures the per-byte transform between DataInputStream
// readByte and aput-byte. Anything past six steps is not the observed scheme.
func extractStreamOps(method string) []streamOp {
	from := strings.LastIndex(method, "readByte()B")
	if from < 0 {
		from = strings.LastIndex(method, "readByte()")
		if from < 0 {
			return nil
		}
	}
	to := strings.Index(method[from:], "aput-byte")
	if to < 0 {
		return nil
	}
	window := method[from : from+to]
	var ops []streamOp
	for _, m := range streamOpRe.FindAllStringSubmatch(window, -1) {
		k, err := strconv.ParseInt(m[1], 10, 32)
		if err != nil {
			continue
		}
		ops = append(ops, streamOp{xor: strings.HasPrefix(m[0], "xor-int"), k: int32(k)})
		if len(ops) >= 6 {
			break
		}
	}
	return ops
}

// decodeStagedStream applies the transform and returns what the stream holds.
// Layout: <skip header><int32 BE length><length transformed bytes → GZIP>.
func decodeStagedStream(data []byte, skip int, ops []streamOp) struct {
	executables [][]byte
	entryCount  int
	entryNames  []string
} {
	var res struct {
		executables [][]byte
		entryCount  int
		entryNames  []string
	}
	if skip+4 > len(data) {
		return res
	}
	n := int(binary.BigEndian.Uint32(data[skip : skip+4]))
	start := skip + 4
	decode := func(src []byte) []byte {
		blob := make([]byte, len(src))
		for i := range src {
			v := int32(int8(src[i]))
			for _, op := range ops {
				if op.xor {
					v ^= op.k
				} else {
					v += op.k
				}
			}
			blob[i] = byte(v)
		}
		return blob
	}
	tryInflate := func(blob []byte) ([]byte, bool) {
		if len(blob) < 2 {
			return nil, false
		}
		if !bytes.HasPrefix(blob, []byte{0x1f, 0x8b}) && !looksLikeZlib(blob[0], blob[1]) {
			return nil, false
		}
		if bytes.HasPrefix(blob, []byte{0x1f, 0x8b}) {
			zr, err := gzip.NewReader(bytes.NewReader(blob))
			if err != nil {
				return nil, false
			}
			defer zr.Close()
			buf := make([]byte, 64<<10)
			var full bytes.Buffer
			for full.Len() < payloadInflateFullLimit {
				r, err := zr.Read(buf)
				if r > 0 {
					full.Write(buf[:r])
				}
				if err != nil {
					break
				}
			}
			return full.Bytes(), true
		}
		if payload, ok := inflatePrefix(blob); ok {
			return payload, true
		}
		return nil, false
	}
	// Interpretation A — the whole stream is one length-prefixed blob (the
	// observed outer packer): <skip><u32 len><len transformed bytes>.
	if n >= 2 && n <= len(data)-start {
		blob := decode(data[start : start+n])
		if inflated, ok := tryInflate(blob); ok && len(inflated) > 0 {
			routeStagedStream(inflated, &res)
			return res
		}
	}
	// Interpretation B — a payload-count header followed by per-entry
	// length-prefixed gzip blobs (the observed embedded b.apk stub writes
	// payload_N.dex files from each entry): <skip><u32 count>{<u32 len><len
	// transformed bytes>}.
	if n >= 1 && n <= 64 {
		cursor := start
		entries := 0
		var inflatedAll [][]byte
		for entries < n && cursor+4 <= len(data) {
			entryLen := int(binary.BigEndian.Uint32(data[cursor : cursor+4]))
			cursor += 4
			if entryLen < 2 || cursor+entryLen > len(data) {
				break
			}
			blob := decode(data[cursor : cursor+entryLen])
			cursor += entryLen
			if inflated, ok := tryInflate(blob); ok && len(inflated) > 0 {
				inflatedAll = append(inflatedAll, inflated)
				entries++
			} else {
				break
			}
		}
		if entries > 0 {
			for _, inflated := range inflatedAll {
				routeStagedStream(inflated, &res)
			}
			return res
		}
	}
	return res
}

// routeStagedStream classifies an inflated staged-stream product: raw DEX/ZIP
// images are executables; everything else is parsed as a staging manifest
// (count, then per entry <pathLen><path><contentLen><content>).
func routeStagedStream(inflated []byte, res *struct {
	executables [][]byte
	entryCount  int
	entryNames  []string
}) {
	switch {
	case bytes.HasPrefix(inflated, []byte("dex\n")), bytes.HasPrefix(inflated, []byte("dey\n")),
		bytes.HasPrefix(inflated, []byte("PK\x03\x04")):
		res.executables = append(res.executables, inflated)
	default:
		names, execs, ok := parseStagedManifest(inflated)
		if ok {
			res.entryCount = len(names)
			res.entryNames = names
			res.executables = execs
		}
	}
}

// parseStagedManifest decodes the staging manifest and returns entry names
// plus the executable entries (DEX/ZIP images) found among the staged files.
func parseStagedManifest(data []byte) ([]string, [][]byte, bool) {
	if len(data) < 4 {
		return nil, nil, false
	}
	count := int(int32(binary.BigEndian.Uint32(data[:4])))
	if count <= 0 || count > streamMaxManifestCount {
		return nil, nil, false
	}
	off := 4
	var names []string
	var execs [][]byte
	seenExec := make(map[uint64]bool)
	for i := 0; i < count && i < streamMaxEntries; i++ {
		if off+4 > len(data) {
			return nil, nil, false
		}
		pathLen := int(int32(binary.BigEndian.Uint32(data[off : off+4])))
		off += 4
		if pathLen <= 0 || pathLen > 65536 || off+pathLen > len(data) {
			return nil, nil, false
		}
		name := string(data[off : off+pathLen])
		off += pathLen
		if off+4 > len(data) {
			return nil, nil, false
		}
		contentLen := int(int32(binary.BigEndian.Uint32(data[off : off+4])))
		off += 4
		if contentLen < 0 || off+contentLen > len(data) {
			return nil, nil, false
		}
		content := data[off : off+contentLen]
		off += contentLen
		if i < 24 {
			names = append(names, fmt.Sprintf("%s (%d B)", name, contentLen))
		}
		if bytes.HasPrefix(content, []byte("dex\n")) || bytes.HasPrefix(content, []byte("dey\n")) ||
			bytes.HasPrefix(content, []byte("PK\x03\x04")) {
			h := fnv64Head(content)
			if !seenExec[h] {
				seenExec[h] = true
				execs = append(execs, content)
			}
		}
	}
	if len(names) == 0 {
		return nil, nil, false
	}
	return names, execs, true
}

// recordStagedStreamPayload emits the artifact finding for a recovered
// stream. The reason prefix matches the encrypted-container corridor so the
// phantom-component corroboration and malware routing pick it up.
func (p *Pipeline) recordStagedStreamPayload(rel string, payload []byte, entryCount int, entryNames []string) {
	sum := sha256.Sum256(payload)
	detail := "sha256=" + hex.EncodeToString(sum[:])
	switch {
	case bytes.HasPrefix(payload, []byte("dex\n")) || bytes.HasPrefix(payload, []byte("dey\n")):
		detail += " (DEX image, " + itoa(len(payload)) + " bytes — the InMemoryDexClassLoader input)"
	case bytes.HasPrefix(payload, []byte("PK\x03\x04")):
		detail += describeRecoveredZip(payload)
	default:
		detail += " (staged manifest)"
	}
	if entryCount > 0 {
		shown := entryNames
		if len(shown) > 12 {
			shown = append(append([]string{}, shown[:12]...), fmt.Sprintf("and %d more", len(entryNames)-12))
		}
		detail += fmt.Sprintf("; the staging manifest declares %d file(s): %s — the dropper writes them into app-private storage at runtime.",
			entryCount, strings.Join(shown, ", "))
	}
	p.result.ArtifactFindings = append(p.result.ArtifactFindings, types.ArtifactFinding{
		Path:     rel,
		Severity: types.SeverityHigh,
		Reason: "Encrypted second-stage container recovered offline: " + detail +
			". The per-byte transform and the GZIP image were reconstructed from the stub's smali; executables are queued for the embedded-code scanner.",
		Stages: []string{"engine: staged-asset stream recovery (smali byte-transform + gzip)", "target: " + rel},
	})
	p.result.Stats.TotalMatches++
}
