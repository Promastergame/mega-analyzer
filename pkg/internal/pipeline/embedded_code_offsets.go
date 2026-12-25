package pipeline

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"io"

	"mega-analyzer/pkg/internal/types"
)

// Limits apply across all assets in one discovery pass. Magic collisions do
// not create unresolved-code findings: only independently validated images
// enter the queue, and the normal parser records unsupported code as partial.
type embeddedOffsetBudget struct {
	searched   int
	candidates int
	checked    int
	expanded   int
	accepted   int
	bytes      int
	denied     int
	limit      string
	seen       map[string]bool
}

const embeddedOffsetMaxCandidates = 64

func (b *embeddedOffsetBudget) check(size int) bool {
	if size < 0 || b.candidates >= embeddedOffsetMaxCandidates || size > (64<<20)-b.checked {
		b.reject("asset executable inventory validation budget exceeded; additional candidates were not validated")
		return false
	}
	b.candidates++
	b.checked += size
	return true
}

func (b *embeddedOffsetBudget) reject(reason string) {
	b.denied++
	b.limit = reason
}

func (b *embeddedOffsetBudget) admit(payload embeddedCodePayload) bool {
	hash := sha256.Sum256(payload.data)
	key := payload.kind + ":" + string(hash[:])
	if b.seen[key] {
		return true
	}
	if b.accepted >= embeddedCodeMaxPayloads || len(payload.data) > (64<<20)-b.bytes {
		return false
	}
	if b.seen == nil {
		b.seen = make(map[string]bool)
	}
	b.seen[key] = true
	b.accepted++
	b.bytes += len(payload.data)
	return true
}

// DEX 041 adds container fields to the header. The recovery parser currently
// supports 035-040 only. Recognize an independently checksummed standalone 041
// image as incomplete coverage instead of either parsing it as 035 or silently
// treating it as ordinary media. Shared/multi-header containers are not carved.
func unsupportedEmbeddedDEXImage(data []byte) []byte {
	image := embeddedDEXExtent(data)
	if len(image) < 120 || string(image[:8]) != "dex\n041\x00" ||
		binary.LittleEndian.Uint32(image[36:40]) != 120 ||
		binary.LittleEndian.Uint32(image[40:44]) != 0x12345678 ||
		binary.LittleEndian.Uint32(image[112:116]) != uint32(len(image)) ||
		binary.LittleEndian.Uint32(image[116:120]) != 0 {
		return nil
	}
	within := func(offset, size uint64) bool {
		return offset <= uint64(len(image)) && size <= uint64(len(image))-offset
	}
	for _, table := range []struct{ header, width int }{{56, 4}, {64, 4}, {72, 12}, {80, 8}, {88, 8}, {96, 32}} {
		count := uint64(binary.LittleEndian.Uint32(image[table.header : table.header+4]))
		offset := uint64(binary.LittleEndian.Uint32(image[table.header+4 : table.header+8]))
		if count > 0 && (offset < 120 || offset%4 != 0 || !within(offset, count*uint64(table.width))) {
			return nil
		}
	}
	if !within(uint64(binary.LittleEndian.Uint32(image[108:112])), uint64(binary.LittleEndian.Uint32(image[104:108]))) {
		return nil
	}
	signature := sha1.Sum(image[32:])
	if !bytes.Equal(image[12:32], signature[:]) || binary.LittleEndian.Uint32(image[8:12]) != adler32.Checksum(image[12:]) {
		return nil
	}
	return image
}

// embeddedDEXExtent uses the image's declared length rather than swallowing
// trailing media or a second payload. validateEmbeddedDEX checks table bounds,
// the SHA-1 signature and Adler-32 checksum over exactly these bytes.
func embeddedDEXExtent(data []byte) []byte {
	if len(data) < 112 || !bytes.HasPrefix(data, []byte("dex\n")) {
		return nil
	}
	size := uint64(binary.LittleEndian.Uint32(data[32:36]))
	if size < 112 || size > embeddedCodeMaxBytes || size > uint64(len(data)) {
		return nil
	}
	return data[:int(size)]
}

// ELF has no single file-size field. Header/table and segment/section extents
// define the exact owned image; unrelated suffix bytes are not hashed as code.
func embeddedELFExtent(data []byte) []byte {
	if len(data) > embeddedCodeMaxBytes {
		data = data[:embeddedCodeMaxBytes]
	}
	if !validEmbeddedELF(data) {
		return nil
	}
	file, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	defer file.Close()
	order := file.ByteOrder
	extent := uint64(52)
	if file.Class == elf.ELFCLASS64 {
		extent = 64
		extent = max(extent, order.Uint64(data[32:40])+uint64(order.Uint16(data[54:56]))*uint64(order.Uint16(data[56:58])))
		extent = max(extent, order.Uint64(data[40:48])+uint64(order.Uint16(data[58:60]))*uint64(order.Uint16(data[60:62])))
	} else {
		extent = max(extent, uint64(order.Uint32(data[28:32]))+uint64(order.Uint16(data[42:44]))*uint64(order.Uint16(data[44:46])))
		extent = max(extent, uint64(order.Uint32(data[32:36]))+uint64(order.Uint16(data[46:48]))*uint64(order.Uint16(data[48:50])))
	}
	for _, program := range file.Progs {
		extent = max(extent, program.Off+program.Filesz)
	}
	for _, section := range file.Sections {
		if section.Type != elf.SHT_NOBITS {
			extent = max(extent, section.Offset+section.Size)
		}
	}
	if extent > uint64(len(data)) || !validEmbeddedELF(data[:int(extent)]) {
		return nil
	}
	return data[:int(extent)]
}

func embeddedOffsetSource(source string, offset int) string {
	if offset == 0 {
		return source
	}
	return fmt.Sprintf("%s#offset=0x%x", source, offset)
}

// Validate the central directory against a bounded EOCD extent. Scanning the
// EOCD permits unrelated bytes after an appended ZIP without relying on its
// extension, and does not mistake inner local headers for separate archives.
func embeddedZIPAt(data []byte, budget *embeddedOffsetBudget) []byte {
	data = data[:min(len(data), embeddedCodeMaxBytes)]
	cursor := 0
	for attempts := 0; attempts < 64 && cursor < len(data); attempts++ {
		rel := bytes.Index(data[cursor:], []byte("PK\x05\x06"))
		if rel < 0 {
			return nil
		}
		at := cursor + rel
		cursor = at + 4
		if len(data)-at < 22 {
			continue
		}
		end := at + 22 + int(binary.LittleEndian.Uint16(data[at+20:at+22]))
		entries := binary.LittleEndian.Uint16(data[at+10 : at+12])
		centralSize := uint64(binary.LittleEndian.Uint32(data[at+12 : at+16]))
		centralOffset := uint64(binary.LittleEndian.Uint32(data[at+16 : at+20]))
		if end > len(data) || binary.LittleEndian.Uint16(data[at+4:at+6]) != 0 ||
			binary.LittleEndian.Uint16(data[at+6:at+8]) != 0 ||
			binary.LittleEndian.Uint16(data[at+8:at+10]) != entries || entries == 0 || entries > 1024 ||
			centralOffset > uint64(at) || centralSize != uint64(at)-centralOffset ||
			centralOffset+4 > uint64(at) || !bytes.Equal(data[centralOffset:centralOffset+4], []byte("PK\x01\x02")) ||
			!budget.check(end) {
			continue
		}
		archive, err := zip.NewReader(bytes.NewReader(data[:end]), int64(end))
		if err != nil || len(archive.File) == 0 || len(archive.File) > 1024 {
			continue
		}
		// For a sliced image, central-directory offsets must resolve to the
		// local header at byte zero, not a second later ZIP in the suffix.
		if len(data) < 30 {
			continue
		}
		firstOffset := int64(30) + int64(binary.LittleEndian.Uint16(data[26:28])) + int64(binary.LittleEndian.Uint16(data[28:30]))
		firstFound := false
		for _, file := range archive.File {
			if offset, err := file.DataOffset(); err == nil && offset == firstOffset {
				firstFound = true
				break
			}
		}
		if !firstFound {
			continue
		}
		return data[:end]
	}
	if cursor < len(data) && bytes.Contains(data[cursor:], []byte("PK\x05\x06")) {
		budget.reject("asset executable inventory ZIP directory budget exceeded; additional directories were not validated")
	}
	return nil
}

func embeddedArchiveImages(data []byte, source, algorithm string, budget *embeddedOffsetBudget) ([]embeddedCodePayload, []types.CodeRecoveryIssue) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(archive.File) > 1024 {
		return nil, nil
	}
	var payloads []embeddedCodePayload
	var issues []types.CodeRecoveryIssue
	for _, entry := range archive.File {
		if entry.FileInfo().IsDir() || entry.UncompressedSize64 < 4 {
			continue
		}
		reader, err := entry.Open()
		if err != nil {
			continue
		}
		// Ordinary documents/resources do not need full decompression merely
		// because they share a ZIP with code. Only executable signatures are
		// expanded, still under one shared actual-byte budget.
		head := make([]byte, 4)
		_, headErr := io.ReadFull(reader, head)
		if headErr != nil || (!bytes.Equal(head, []byte("dex\n")) && !bytes.Equal(head, []byte{0x7f, 'E', 'L', 'F'})) {
			_ = reader.Close()
			continue
		}
		if entry.UncompressedSize64 > embeddedCodeMaxBytes || entry.UncompressedSize64 > uint64((64<<20)-budget.expanded) {
			_ = reader.Close()
			budget.reject("asset executable inventory ZIP expansion budget exceeded; executable entry was not validated")
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(reader, int64(min(embeddedCodeMaxBytes, (64<<20)-budget.expanded))-3))
		closeErr := reader.Close()
		body = append(head, body...)
		budget.expanded += len(body)
		if readErr != nil || closeErr != nil || len(body) > embeddedCodeMaxBytes || uint64(len(body)) != entry.UncompressedSize64 || !budget.check(len(body)) {
			continue
		}
		if unsupportedEmbeddedDEXImage(body) != nil {
			issues = append(issues, types.CodeRecoveryIssue{Source: source + "!/" + entry.Name, Reason: "validated embedded DEX version 041 is not supported by the recovery parser"})
			continue
		}
		payload, candidate, imageErr := embeddedAssetImage(body)
		if !candidate || imageErr != nil {
			continue
		}
		payload.source = source + "!/" + entry.Name
		payload.algorithm = algorithm + "; ZIP entry CRC/length and executable image independently validated"
		payloads = append(payloads, payload)
	}
	return payloads, issues
}

// discoverAssetOffsetCode carves only independently validated images. Prefix
// and arbitrary magic collisions stay out of the report; byte offsets remain
// in provenance after the recovered image is placed under its content hash.
func discoverAssetOffsetCode(data []byte, source string, budget *embeddedOffsetBudget) ([]embeddedCodePayload, []types.CodeRecoveryIssue) {
	deniedBefore := budget.denied
	var payloads []embeddedCodePayload
	var issues []types.CodeRecoveryIssue
	for cursor := 0; cursor < len(data); {
		offset := len(data)
		for _, magic := range [][]byte{[]byte("dex\n"), {0x7f, 'E', 'L', 'F'}, []byte("PK\x03\x04")} {
			if relative := bytes.Index(data[cursor:], magic); relative >= 0 {
				offset = min(offset, cursor+relative)
			}
		}
		if offset == len(data) {
			break
		}
		if budget.searched >= embeddedOffsetMaxCandidates {
			budget.reject("asset executable inventory signature budget exceeded; additional signatures were not validated")
			break
		}
		budget.searched++
		cursor = offset + 4
		suffix := data[offset:]
		var image []byte
		kind := ""
		switch {
		case bytes.HasPrefix(suffix, []byte("dex\n")):
			image = embeddedDEXExtent(suffix)
			if image == nil || !budget.check(len(image)) {
				continue
			}
			if unsupportedEmbeddedDEXImage(image) != nil {
				issues = append(issues, types.CodeRecoveryIssue{Source: embeddedOffsetSource(source, offset), Reason: "validated embedded DEX version 041 is not supported by the recovery parser"})
				cursor = offset + len(image)
				continue
			}
			if !validateEmbeddedDEX(image) {
				continue
			}
			kind = "dex"
		case bytes.HasPrefix(suffix, []byte{0x7f, 'E', 'L', 'F'}):
			if !budget.check(min(len(suffix), embeddedCodeMaxBytes)) {
				continue
			}
			image = embeddedELFExtent(suffix)
			if image == nil {
				continue
			}
			kind = "elf"
		default:
			image = embeddedZIPAt(suffix, budget)
			if image == nil {
				continue
			}
		}
		origin := embeddedOffsetSource(source, offset)
		algorithm := fmt.Sprintf("asset carving at byte offset %d (0x%x); executable image independently validated", offset, offset)
		var found []embeddedCodePayload
		if kind != "" {
			found = []embeddedCodePayload{{data: image, kind: kind, source: origin, algorithm: algorithm}}
		} else {
			payload, candidate, err := embeddedAssetImage(image)
			if candidate && err == nil {
				payload.source, payload.algorithm = origin, algorithm+"; APK with manifest and validated executable entries"
				found = []embeddedCodePayload{payload}
			} else {
				var archiveIssues []types.CodeRecoveryIssue
				found, archiveIssues = embeddedArchiveImages(image, origin, algorithm, budget)
				issues = append(issues, archiveIssues...)
			}
		}
		for _, payload := range found {
			if !budget.admit(payload) {
				issues = append(issues, types.CodeRecoveryIssue{Source: payload.source, Reason: "validated embedded executable exceeds asset recovery budget"})
				continue
			}
			payloads = append(payloads, payload)
		}
		// Do not rescan ELF/DEX internals or ZIP local headers as unrelated
		// payloads. Their owned content is processed through its format.
		cursor = offset + len(image)
	}
	if budget.denied > deniedBefore {
		issues = append(issues, types.CodeRecoveryIssue{Source: source, Reason: budget.limit})
	}
	return payloads, issues
}
