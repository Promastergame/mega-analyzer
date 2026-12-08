package pipeline

import (
	"regexp"
	"crypto/sha256"
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"
)

// recoverRawArrayContainers scans the RAW dex bytes for fill-array-data
// payload pseudo-structures (ident 0x0300 LE, element width 1..8, element
// count u32) and reassembles every candidate whose bytes carry an executable
// magic. The smali IR elides array contents (".array-data 9" header only), so
// the raw dex is the only source for the payload (observed: the b.apk stub's
// 7-class DEX carried the whole stage-3 image inside one array).
const (
	arrayMaxWords      = 1 << 24 // 16M elements per block
	arrayMaxBytesTotal = 64 << 20
)

func recoverRawArrayContainers(data []byte, source string) []embeddedCodePayload {
	var out []embeddedCodePayload
	totalBytes := 0
	seen := make(map[uint64]bool)
	for i := 0; i+8 <= len(data); i++ {
		if data[i] != 0x00 || data[i+1] != 0x03 {
			continue
		}
		width := int(binary.LittleEndian.Uint16(data[i+2 : i+4]))
		if width < 1 || width > 8 {
			continue
		}
		count := int(binary.LittleEndian.Uint32(data[i+4 : i+8]))
		if count == 0 || count > arrayMaxWords {
			continue
		}
		total := count * width
		if total < 64 || i+8+total > len(data) || totalBytes+total > arrayMaxBytesTotal {
			continue
		}
		blob := data[i+8 : i+8+total]
		payload, ok := arrayContainerPayload(blob)
		if !ok {
			continue
		}
		sum := sha256.Sum256(payload)
		key := binary.BigEndian.Uint64(sum[:8])
		if seen[key] {
			i += 8 + total
			continue
		}
		seen[key] = true
		totalBytes += len(payload)
		kind := "dex"
		if bytes.HasPrefix(payload, []byte("PK\x03\x04")) {
			kind = "apk"
		}
		out = append(out, embeddedCodePayload{
			data:      payload,
			kind:      kind,
			source:    source + "#fill-array",
			algorithm: "fill-array container recovery (raw dex 0x0300 payload reassembly)",
			decrypted: true,
		})
		i += 8 + total
	}
	return out
}

// assembleArrayBlocks parses ".array-data <width>" blocks from the smali IR
// text and returns the assembled byte blobs for every complete block.
func assembleArrayBlocks(ir string) [][]byte {
	var out [][]byte
	width := 0
	var words []uint64
	flush := func() {
		if width > 0 && len(words) > 0 && len(words) <= arrayMaxWords {
			out = append(out, assembleWords(width, words))
		}
		width, words = 0, words[:0]
	}
	for _, line := range strings.Split(ir, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, ".end array-data") {
			flush()
			continue
		}
		if strings.HasPrefix(trimmed, ".array-data") {
			flush()
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				if w, err := strconv.Atoi(fields[1]); err == nil && w >= 1 && w <= 8 {
					width = w
				}
			}
			continue
		}
		if width == 0 || trimmed == "" || trimmed[0] == '#' || trimmed[0] == '.' {
			continue
		}
		if !strings.HasPrefix(trimmed, "0x") && !strings.HasPrefix(trimmed, "0X") {
			continue
		}
		if v, err := strconv.ParseUint(trimmed[2:], 16, 64); err == nil {
			if len(words) < arrayMaxWords {
				words = append(words, v)
			}
		}
	}
	flush()
	return out
}

// assembleWords serializes width-byte little-endian units, the way Dalvik
// encodes fill-array-data payloads.
func assembleWords(width int, words []uint64) []byte {
	buf := make([]byte, 0, len(words)*width)
	for _, w := range words {
		var tmp [8]byte
		binary.LittleEndian.PutUint64(tmp[:], w)
		buf = append(buf, tmp[:width]...)
	}
	return buf
}

// arrayContainerPayload returns the executable payload inside an assembled
// array: the DEX/ZIP magic must sit at the start (or within the first 1 KiB,
// in front of a small wrapper header).
func arrayContainerPayload(blob []byte) ([]byte, bool) {
	if bytes.HasPrefix(blob, []byte("dex\n")) || bytes.HasPrefix(blob, []byte("dey\n")) ||
		bytes.HasPrefix(blob, []byte("PK\x03\x04")) {
		return blob, true
	}
	limit := len(blob)
	if limit > 1024 {
		limit = 1024
	}
	head := blob[:limit]
	if i := bytes.Index(head, []byte("dex\n")); i >= 0 && (i&3) == 0 {
		return blob[i:], true
	}
	if i := bytes.Index(head, []byte("PK\x03\x04")); i >= 0 {
		return blob[i:], true
	}
	return nil, false
}

func payloadSuffix(kind string) string {
	if kind == "apk" {
		return ".apk"
	}
	if kind == "elf" {
		return ".so"
	}
	return ".dex"
}

// recoverEmbeddedStagedStreams detects the staged-asset reader signature in
// the classes of an ALREADY-SCANNED recovered container and applies it to the
// container's own asset entries (map keys keep their "assets/" prefix, the
// smali const-string names are asset-root relative).
func recoverEmbeddedStagedStreams(index *embeddedCodeIndex, assets map[string][]byte, source string) []embeddedCodePayload {
	if index == nil || len(assets) == 0 {
		return nil
	}
	byName := make(map[string][]byte, len(assets))
	for name, data := range assets {
		byName[strings.TrimPrefix(name, "assets/")] = data
	}
	var out []embeddedCodePayload
	total := 0
	for _, unit := range index.classes {
		if total >= payloadRecoveryMaxFound {
			break
		}
		ir := string(unit.ir)
		if !strings.Contains(ir, "DataInputStream") ||
			(!strings.Contains(ir, "GZIPInputStream") && !strings.Contains(ir, "InMemoryDexClassLoader")) {
			continue
		}
		skip := -1
		if m := skipBytesRe.FindStringSubmatch(ir); m != nil {
			skip, _ = strconv.Atoi(m[1])
		} else if idx := strings.Index(ir, "skipBytes"); idx >= 0 {
			constRe := regexp.MustCompile(`const(?:/\d+)? v\d+, (-?\d+|0x[0-9a-fA-F]+)`)
			for _, cm := range constRe.FindAllStringSubmatch(ir[:idx], -1) {
				if v, err := strconv.ParseInt(cm[1], 0, 32); err == nil {
					skip = int(v)
				}
			}
		}
		if skip < 0 || skip > streamMaxSkip {
			continue
		}
		ops := extractStreamOps(ir)
		if len(ops) == 0 {
			continue
		}
		for _, m := range constStringRe.FindAllStringSubmatch(ir, -1) {
			name := m[1]
			data, ok := byName[name]
			if !ok || len(data) < 64 || total >= payloadRecoveryMaxFound {
				continue
			}
			results := decodeStagedStream(data, skip, ops)
			for _, payload := range results.executables {
				total++
				kind := "dex"
				if bytes.HasPrefix(payload, []byte("PK\x03\x04")) {
					kind = "apk"
				}
				out = append(out, embeddedCodePayload{
					data:      payload,
					kind:      kind,
					source:    source + "!" + name + " (embedded staged-stream-recovered)",
					algorithm: "embedded staged-asset stream recovery (smali byte-transform + gzip)",
					decrypted: true,
				})
			}
		}
	}
	return out
}