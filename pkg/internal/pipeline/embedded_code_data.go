package pipeline

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"mega-analyzer/pkg/internal/types"
)

const (
	embeddedCodeMaxBytes = 16 << 20
	// APKs stored under assets/ are complete application containers rather
	// than individual code images.  Real droppers routinely carry a payload
	// larger than the per-image DEX/ELF limit (and more than 1024 ZIP entries),
	// so give the bounded APK reader a larger, still finite budget.  Ordinary
	// assets and standalone images keep the tighter 16 MiB limit.
	embeddedAPKAssetMaxBytes         = 256 << 20
	embeddedAPKAssetMaxExpandedBytes = 512 << 20
	embeddedAPKAssetMaxEntries       = 16384
	embeddedAssetTotalMaxBytes       = 320 << 20
	embeddedCodeMaxQueueBytes        = 512 << 20
	embeddedCodeMaxClasses           = 4096
	embeddedCodeMaxChunks            = 4096
	embeddedCodeMaxDepth             = 4
	embeddedCodeMaxPayloads          = 32
	// Complete nested APKs commonly carry dozens of split DEX files. Keep a
	// separate bounded queue for those container children; discovery/decryptor
	// candidate limits remain at embeddedCodeMaxPayloads.
	embeddedCodeMaxQueuePayloads = 128

	// Recovered-container scan budgets. The embedded-code scan is sequential
	// (~45 ms per class); a dropped whole-app DEX (observed: 6668 classes)
	// used to consume the global analysis timeout before the remaining
	// post-processing could run. The phase budget bounds the whole embedded
	// stage; each container gets its own slice so one huge DEX cannot starve
	// the next queue item (the staged installer APK).
	embeddedScanPhaseBudget     = 150 * time.Second
	embeddedContainerScanBudget = 75 * time.Second
)

// embeddedClassScanPriority orders recovered classes for the bounded
// container scan: 0 = likely application/payload code, 1 = likely vendored
// SDK/library code that is skipped last if the budget runs out.
func embeddedClassScanPriority(className string) int {
	for _, prefix := range []string{
		"Landroidx/", "Landroid/support/", "Landroid/arch/", "Lcom/google/",
		"Lcom/facebook/", "Lkotlin/", "Lkotlinx/", "Lokhttp3/", "Lokio/",
		"Lorg/jetbrains/", "Lorg/intellij/", "Lio/grpc/", "Lcom/squareup/",
		"Lcom/bumptech/", "Lorg/apache/", "Lorg/json/", "Ljavax/",
		"Landroid/support/multidex/", "Lme/tigkey/", "Lio/flutter/",
		"Lorg/checkerframework/",
	} {
		if strings.HasPrefix(className, prefix) {
			return 1
		}
	}
	return 0
}

type embeddedCodeClass struct {
	path  string
	ir    []byte
	class *types.SmaliClass
	lines []string
	// signaturesOnly marks classes parsed with ParseSignatures (no method
	// bodies). They must never be handed to processContent as a parsed AST.
	signaturesOnly bool
}

type embeddedCodePayload struct {
	data      []byte
	kind      string
	source    string
	method    string
	algorithm string
	fragments []types.RecoveredFragment
	// decrypted marks payloads recovered by the bounded static decryptor —
	// they may exceed the raw embedded-code byte budget (the encryptor
	// compressed/padded the container before encrypting).
	decrypted bool
	// staticStage joins sibling DEX images from one validated container.
	staticStage *embeddedStaticStage
}

type embeddedLiteralArray struct {
	width  int
	values []int64
}

func (a embeddedLiteralArray) bytes() []byte {
	if a.width != 1 {
		return nil
	}
	data := make([]byte, len(a.values))
	for i, value := range a.values {
		data[i] = byte(value)
	}
	return data
}

// Literal arrays are read as data. No sample instruction or host API runs.
func embeddedMethodArrays(method *types.SmaliMethod) map[string]embeddedLiteralArray {
	arrays := make(map[string]embeddedLiteralArray)
	label, total := "", 0
	for i := 0; i < len(method.Body); i++ {
		line := strings.TrimSpace(strings.SplitN(method.Body[i], "#", 2)[0])
		if strings.HasPrefix(line, ":") {
			label = strings.Fields(line)[0]
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != ".array-data" || label == "" {
			continue
		}
		width, err := strconv.Atoi(fields[1])
		if err != nil || (width != 1 && width != 4) {
			continue
		}
		array := embeddedLiteralArray{width: width}
		valid, ended := true, false
		for i++; i < len(method.Body); i++ {
			line = strings.TrimSpace(strings.SplitN(method.Body[i], "#", 2)[0])
			if line == ".end array-data" {
				ended = true
				break
			}
			if line == "" {
				continue
			}
			literal := strings.TrimRight(line, "tTsSlL")
			value, parseErr := strconv.ParseInt(literal, 0, 64)
			if parseErr != nil || (width == 1 && (value < -128 || value > 255)) ||
				(width == 4 && (value < -1<<31 || value > 1<<32-1)) || total+width > embeddedCodeMaxBytes {
				valid = false
				continue
			}
			array.values = append(array.values, value)
			total += width
		}
		if valid && ended && len(array.values) > 0 && len(arrays) < embeddedCodeMaxChunks {
			arrays[label] = array
		}
	}
	return arrays
}

var (
	embeddedFillRE     = regexp.MustCompile(`^fill-array-data\s+([vp]\d+),\s*(:\S+)`)
	embeddedPutRE      = regexp.MustCompile(`^aput-byte\s+([vp]\d+),\s*([vp]\d+),\s*([vp]\d+)`)
	embeddedConstRE    = regexp.MustCompile(`^const(?:/\S+)?\s+([vp]\d+),\s*(-?(?:0x[0-9a-fA-F]+|\d+))\b`)
	embeddedAddRE      = regexp.MustCompile(`^add-int(?:/2addr)?\s+([vp]\d+),\s*([vp]\d+)(?:,\s*([vp]\d+))?`)
	embeddedFeedbackRE = regexp.MustCompile(`^add-int/lit(?:8|16)\s+([vp]\d+),\s*([vp]\d+),\s*(-?(?:0x[0-9a-fA-F]+|\d+))\b`)
)

type embeddedFeedbackChunk struct {
	offset         int
	data, key      []byte
	step           byte
	source, method string
}

func embeddedDestinationOffset(lines []string, at int, indexReg string) (int, bool) {
	start := max(0, at-8)
	base := indexReg
	addition := false
	for i := at - 1; i >= start; i-- {
		if addition {
			if m := embeddedConstRE.FindStringSubmatch(lines[i]); m != nil && m[1] == base {
				value, err := strconv.ParseInt(m[2], 0, 64)
				return int(value), err == nil && value >= 0 && value < embeddedCodeMaxBytes
			}
			continue
		}
		if m := embeddedAddRE.FindStringSubmatch(lines[i]); m != nil && m[1] == indexReg {
			base, addition = m[1], true
			if m[3] != "" {
				// One addend must be a nearby constant base, the other the loop index.
				for j := i - 1; j >= start; j-- {
					if c := embeddedConstRE.FindStringSubmatch(lines[j]); c != nil && (c[1] == m[2] || c[1] == m[3]) {
						value, err := strconv.ParseInt(c[2], 0, 64)
						return int(value), err == nil && value >= 0 && value < embeddedCodeMaxBytes
					}
				}
				return 0, false
			}
		}
	}
	return 0, false
}

// Recognize a keyed feedback loop by its key-array write and arithmetic, not by
// class, method, domain, file name, or sample hash. A valid DEX checksum is also
// required before any reconstructed bytes can enter analysis.
func embeddedFeedbackChunks(unit embeddedCodeClass) []embeddedFeedbackChunk {
	var chunks []embeddedFeedbackChunk
	for mi := range unit.class.Methods {
		method := &unit.class.Methods[mi]
		if method.ReturnType != "[B" || !strings.HasSuffix(method.Params, "[B") || method.Registers < 2 {
			continue
		}
		arrays := embeddedMethodArrays(method)
		if len(arrays) < 2 {
			continue
		}
		outputReg := fmt.Sprintf("v%d", method.Registers-1)
		lines := make([]string, len(method.Body))
		for i, line := range method.Body {
			lines[i] = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		}
		active := make(map[string]string)
		lastFill := make(map[string]int)
		for i, line := range lines {
			if fill := embeddedFillRE.FindStringSubmatch(line); fill != nil {
				active[fill[1]], lastFill[fill[1]] = fill[2], i
			}
			put := embeddedPutRE.FindStringSubmatch(line)
			if put == nil || put[2] != outputReg {
				continue
			}
			offset, ok := embeddedDestinationOffset(lines, i, put[3])
			if !ok {
				continue
			}
			keyReg, step, proof := "", byte(0), false
			for j := i - 1; j >= max(0, i-28); j-- {
				keyPut := embeddedPutRE.FindStringSubmatch(lines[j])
				if keyPut == nil || keyPut[2] == outputReg {
					continue
				}
				key := arrays[active[keyPut[2]]]
				if key.width != 1 || len(key.values) < 2 || len(key.values) > 256 {
					continue
				}
				for k := j - 1; k >= max(0, j-5); k-- {
					add := embeddedFeedbackRE.FindStringSubmatch(lines[k])
					if add == nil || add[1] != keyPut[1] || add[2] != keyPut[1] {
						continue
					}
					n, err := strconv.ParseInt(add[3], 0, 64)
					prefix := strings.Join(lines[max(0, k-12):k], "\n")
					if err == nil && n >= -128 && n <= 127 && strings.Count(prefix, "xor-int") >= 2 && strings.Contains(prefix, "aget-byte") {
						keyReg, step, proof = keyPut[2], byte(n), true
					}
					break
				}
				if proof {
					break
				}
			}
			if !proof {
				continue
			}
			dataReg, newest := "", -1
			for reg, label := range active {
				array := arrays[label]
				if reg != keyReg && array.width == 1 && len(array.values) > 32 && lastFill[reg] > newest {
					dataReg, newest = reg, lastFill[reg]
				}
			}
			if dataReg == "" {
				continue
			}
			data, key := arrays[active[dataReg]].bytes(), arrays[active[keyReg]].bytes()
			if offset+len(data) > embeddedCodeMaxBytes {
				continue
			}
			chunks = append(chunks, embeddedFeedbackChunk{offset: offset, data: data, key: key, step: step, source: unit.path, method: method.Name})
			if len(chunks) >= embeddedCodeMaxChunks {
				return chunks
			}
		}
	}
	return chunks
}

func recoverEmbeddedFeedbackDEX(classes []embeddedCodeClass) ([]embeddedCodePayload, bool, error) {
	loader, inflater := false, false
	for _, unit := range classes {
		code := string(unit.ir)
		loader = loader || strings.Contains(code, "InMemoryDexClassLoader") || strings.Contains(code, "ZGFsdmlrLnN5c3RlbS5Jbk1lbW9yeURleENsYXNzTG9hZGVy")
		inflater = inflater || strings.Contains(code, "Ljava/util/zip/Inflater;")
	}
	if !loader || !inflater {
		return nil, false, nil
	}
	byOffset := make(map[int]embeddedFeedbackChunk)
	for _, unit := range classes {
		for _, chunk := range embeddedFeedbackChunks(unit) {
			if prior, exists := byOffset[chunk.offset]; exists {
				if !bytes.Equal(prior.data, chunk.data) || !bytes.Equal(prior.key, chunk.key) || prior.step != chunk.step {
					return nil, true, fmt.Errorf("conflicting embedded chunks at %d", chunk.offset)
				}
				continue
			}
			byOffset[chunk.offset] = chunk
		}
	}
	if len(byOffset) < 2 {
		if len(byOffset) == 1 {
			return nil, true, fmt.Errorf("incomplete embedded feedback chunk set")
		}
		return nil, false, nil
	}
	offsets := make([]int, 0, len(byOffset))
	for offset := range byOffset {
		offsets = append(offsets, offset)
	}
	sort.Ints(offsets)
	var reconstructed []byte
	for _, offset := range offsets {
		chunk := byOffset[offset]
		if offset != len(reconstructed) {
			return nil, true, fmt.Errorf("missing or overlapping embedded chunk at %d", len(reconstructed))
		}
		if len(reconstructed)+len(chunk.data) > embeddedCodeMaxBytes {
			return nil, true, fmt.Errorf("embedded byte budget exceeded")
		}
		key := append([]byte(nil), chunk.key...)
		for i, value := range chunk.data {
			slot := i % len(key)
			plain := value ^ key[slot]
			key[slot] = (key[slot] ^ plain) + chunk.step
			reconstructed = append(reconstructed, plain)
		}
	}
	if len(reconstructed) < 8 {
		return nil, true, fmt.Errorf("truncated embedded container")
	}
	expected := binary.BigEndian.Uint32(reconstructed[:4])
	if expected < 8 || expected > embeddedCodeMaxBytes {
		return nil, true, fmt.Errorf("invalid inflated embedded length")
	}
	reader := bytes.NewReader(reconstructed[4:])
	zr, err := zlib.NewReader(reader)
	if err != nil {
		return nil, true, err
	}
	container, err := io.ReadAll(io.LimitReader(zr, int64(expected)+1))
	closeErr := zr.Close()
	if err != nil || closeErr != nil || len(container) != int(expected) || reader.Len() != 0 {
		return nil, true, fmt.Errorf("embedded zlib length/checksum mismatch")
	}
	payloads, err := splitEmbeddedDEXContainer(container)
	for i := range payloads {
		payloads[i].source = byOffset[offsets[0]].source
		payloads[i].method = byOffset[offsets[0]].method
		payloads[i].algorithm = "constant byte-array XOR feedback + zlib; contiguous offsets; DEX SHA-1/Adler-32 verified"
	}
	return payloads, true, err
}

func validateEmbeddedDEX(data []byte) bool {
	if len(data) < 112 || len(data) > embeddedCodeMaxBytes || !bytes.HasPrefix(data, []byte("dex\n")) || data[7] != 0 ||
		binary.LittleEndian.Uint32(data[32:36]) != uint32(len(data)) || binary.LittleEndian.Uint32(data[36:40]) != 112 {
		return false
	}
	version := string(data[4:7])
	if (version != "035" && version != "037" && version != "038" && version != "039" && version != "040") || binary.LittleEndian.Uint32(data[40:44]) != 0x12345678 {
		return false
	}
	within := func(offset, size uint64) bool { return offset <= uint64(len(data)) && size <= uint64(len(data))-offset }
	for _, table := range []struct{ header, width int }{{56, 4}, {64, 4}, {72, 12}, {80, 8}, {88, 8}, {96, 32}} {
		count := uint64(binary.LittleEndian.Uint32(data[table.header : table.header+4]))
		offset := uint64(binary.LittleEndian.Uint32(data[table.header+4 : table.header+8]))
		if count > 0 && (offset < 112 || offset%4 != 0 || !within(offset, count*uint64(table.width))) {
			return false
		}
	}
	dataSize, dataOffset := uint64(binary.LittleEndian.Uint32(data[104:108])), uint64(binary.LittleEndian.Uint32(data[108:112]))
	if !within(dataOffset, dataSize) {
		return false
	}
	signature := sha1.Sum(data[32:])
	return bytes.Equal(data[12:32], signature[:]) && binary.LittleEndian.Uint32(data[8:12]) == adler32.Checksum(data[12:])
}

func splitEmbeddedDEXContainer(data []byte) ([]embeddedCodePayload, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("truncated DEX container")
	}
	count := binary.BigEndian.Uint32(data[:4])
	if count == 0 || count > 32 {
		return nil, fmt.Errorf("invalid DEX container count")
	}
	position := 4
	var payloads []embeddedCodePayload
	for i := uint32(0); i < count; i++ {
		if position+4 > len(data) {
			return nil, fmt.Errorf("truncated DEX length")
		}
		size := int(binary.BigEndian.Uint32(data[position : position+4]))
		position += 4
		if size < 112 || size > len(data)-position {
			return nil, fmt.Errorf("invalid embedded DEX size")
		}
		dex := data[position : position+size]
		position += size
		if !validateEmbeddedDEX(dex) {
			return nil, fmt.Errorf("embedded DEX checksum/header mismatch")
		}
		payloads = append(payloads, embeddedCodePayload{kind: "dex", data: dex})
	}
	if position != len(data) {
		return nil, fmt.Errorf("trailing DEX container bytes")
	}
	return payloads, nil
}
