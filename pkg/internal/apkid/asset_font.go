package apkid

import (
	"encoding/binary"
	"sort"
)

const sfntChecksumMagic = 0xb1b0afba

type sfntTable struct {
	tag          string
	offset, size int
	checksum     uint32
}

// sfntMediaEnd validates a standalone OpenType font, not a collection or a
// compressed wrapper. Both outline flavors may use .otf, but .ttf is only for
// TrueType outlines. The boundary comes from checked tables, not the file size.
func sfntMediaEnd(data []byte, allowCFF bool) int {
	if len(data) < 12 {
		return 0
	}
	be := binary.BigEndian
	flavor := string(data[:4])
	isTT := flavor == "\x00\x01\x00\x00"
	if !isTT && !(allowCFF && flavor == "OTTO") {
		return 0
	}
	count := int(be.Uint16(data[4:6]))
	directoryEnd := 12 + 16*count
	if count < 9 || count > 256 || directoryEnd > len(data) {
		return 0
	}
	// Ignore the legacy binary-search hints. Their values are never used to
	// address the file, and some otherwise sound fonts have stale hints.
	directory := make([]sfntTable, 0, count)
	lastTag := ""
	for p := 12; p < directoryEnd; p += 16 {
		tag := string(data[p : p+4])
		if !sfntTag(tag) || tag <= lastTag {
			return 0
		}
		lastTag = tag
		off := uint64(be.Uint32(data[p+8 : p+12]))
		size := uint64(be.Uint32(data[p+12 : p+16]))
		if off&3 != 0 || off < uint64(directoryEnd) || off+size > uint64(len(data)) || (size == 0 && tag != "glyf") {
			return 0
		}
		directory = append(directory, sfntTable{tag, int(off), int(size), be.Uint32(data[p+4 : p+8])})
	}
	sort.Slice(directory, func(i, j int) bool {
		a, b := directory[i], directory[j]
		if a.offset == b.offset {
			return a.size < b.size // An empty glyf can share the next table's offset.
		}
		return a.offset < b.offset
	})

	tables := make(map[string][]byte, count)
	end := directoryEnd
	fontSum := sfntChecksum(data[:directoryEnd])
	for _, entry := range directory {
		if entry.offset < end || !sfntZeroes(data[end:entry.offset]) {
			return 0
		}
		end = entry.offset + entry.size
		body := data[entry.offset:end]
		sum := sfntChecksum(body)
		fontSum += sum
		if entry.tag == "head" {
			if len(body) != 54 {
				return 0
			}
			// The head directory checksum treats checkSumAdjustment as zero.
			sum -= be.Uint32(body[8:12])
		}
		if sum != entry.checksum {
			return 0
		}
		tables[entry.tag] = body
	}
	if fontSum != sfntChecksumMagic || !sfntRequiredTables(tables, isTT) {
		return 0
	}
	// Include at most the usual alignment padding after the last table. Never
	// claim a nonzero byte beyond the last table as part of the font.
	for end < len(data) && end&3 != 0 && data[end] == 0 {
		end++
	}
	return end
}

func sfntTag(tag string) bool {
	space := false
	for i := range len(tag) {
		b := tag[i]
		if b < ' ' || b > '~' || i == 0 && b == ' ' || space && b != ' ' {
			return false
		}
		space = b == ' '
	}
	return true
}

func sfntZeroes(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}

func sfntChecksum(data []byte) uint32 {
	var sum uint32
	for len(data) >= 4 {
		sum += binary.BigEndian.Uint32(data)
		data = data[4:]
	}
	for i, b := range data {
		sum += uint32(b) << (24 - 8*i)
	}
	return sum
}

func sfntRequiredTables(tables map[string][]byte, isTT bool) bool {
	be := binary.BigEndian
	head, maxp, hhea := tables["head"], tables["maxp"], tables["hhea"]
	if len(head) != 54 || be.Uint32(head) != 0x10000 || be.Uint32(head[12:16]) != 0x5f0f3cf5 || be.Uint16(head[52:54]) != 0 {
		return false
	}
	units := be.Uint16(head[18:20])
	locFormat := be.Uint16(head[50:52])
	if units < 16 || units > 16384 || locFormat > 1 || len(maxp) < 6 || len(hhea) != 36 ||
		be.Uint32(hhea) != 0x10000 || be.Uint16(hhea[32:34]) != 0 {
		return false
	}
	glyphs, metrics := int(be.Uint16(maxp[4:6])), int(be.Uint16(hhea[34:36]))
	if metrics == 0 || metrics > glyphs || len(tables["hmtx"]) != 4*metrics+2*(glyphs-metrics) ||
		!sfntCmap(tables["cmap"]) || !sfntName(tables["name"]) || !sfntOS2(tables["OS/2"]) {
		return false
	}
	post := tables["post"]
	if len(post) < 32 {
		return false
	}
	switch be.Uint32(post) {
	case 0x10000, 0x20000, 0x25000, 0x30000, 0x40000:
	default:
		return false
	}
	if isTT {
		glyf, ok := tables["glyf"]
		return ok && len(maxp) == 32 && be.Uint32(maxp) == 0x10000 && tables["CFF "] == nil && tables["CFF2"] == nil &&
			sfntLoca(tables["loca"], glyf, glyphs, locFormat == 1)
	}
	if len(maxp) != 6 || be.Uint32(maxp) != 0x5000 || tables["glyf"] != nil || tables["loca"] != nil {
		return false
	}
	cff, cff2 := tables["CFF "], tables["CFF2"]
	return (cff2 == nil && sfntCFF(cff, 1, glyphs)) || (cff == nil && sfntCFF(cff2, 2, glyphs))
}

func sfntLoca(loca, glyf []byte, glyphs int, wide bool) bool {
	stride := 2
	if wide {
		stride = 4
	}
	if len(loca) != (glyphs+1)*stride {
		return false
	}
	previous := 0
	for i := 0; i < len(loca); i += stride {
		var offset uint32
		if wide {
			offset = binary.BigEndian.Uint32(loca[i:])
		} else {
			offset = uint32(binary.BigEndian.Uint16(loca[i:])) * 2
		}
		if uint64(offset) > uint64(len(glyf)) || int(offset) < previous || i == 0 && offset != 0 {
			return false
		}
		if n := int(offset) - previous; n != 0 && n < 10 { // Glyph header.
			return false
		}
		previous = int(offset)
	}
	// Some producers include up to three alignment bytes in the glyf length.
	return len(glyf)-previous < 4 && sfntZeroes(glyf[previous:])
}

func sfntOS2(data []byte) bool {
	if len(data) < 78 {
		return false
	}
	switch binary.BigEndian.Uint16(data) {
	case 0:
		return true
	case 1:
		return len(data) >= 86
	case 2, 3, 4:
		return len(data) >= 96
	case 5:
		return len(data) >= 100
	}
	return false
}

func sfntName(data []byte) bool {
	if len(data) < 6 {
		return false
	}
	be := binary.BigEndian
	format := be.Uint16(data)
	count := int(be.Uint16(data[2:4]))
	start := int(be.Uint16(data[4:6]))
	recordEnd := 6 + 12*count
	if format > 1 || count == 0 || start < recordEnd || start > len(data) {
		return false
	}
	storage := len(data) - start
	for p := 6; p < recordEnd; p += 12 {
		if int(be.Uint16(data[p+8:p+10]))+int(be.Uint16(data[p+10:p+12])) > storage {
			return false
		}
	}
	if format == 1 {
		if start-recordEnd < 2 {
			return false
		}
		count := int(be.Uint16(data[recordEnd:]))
		p := recordEnd + 2
		if 4*count > start-p {
			return false
		}
		for range count {
			if int(be.Uint16(data[p:p+2]))+int(be.Uint16(data[p+2:p+4])) > storage {
				return false
			}
			p += 4
		}
	}
	return true
}

func sfntCmap(data []byte) bool {
	if len(data) < 4 || binary.BigEndian.Uint16(data) != 0 {
		return false
	}
	count := int(binary.BigEndian.Uint16(data[2:4]))
	directoryEnd := 4 + 8*count
	if count == 0 || count > 256 || directoryEnd > len(data) {
		return false
	}
	var haveMapping bool
	for p := 4; p < directoryEnd; p += 8 {
		off := uint64(binary.BigEndian.Uint32(data[p+4 : p+8]))
		if off < uint64(directoryEnd) || off > uint64(len(data)-2) {
			return false
		}
		mapping, valid := sfntCmapSubtable(data[off:])
		if !valid {
			return false
		}
		haveMapping = haveMapping || mapping
	}
	return haveMapping
}

func sfntCmapSubtable(data []byte) (mapping, valid bool) {
	be := binary.BigEndian
	format := be.Uint16(data)
	var length uint64
	switch format {
	case 0, 2, 4, 6:
		if len(data) < 4 {
			return false, false
		}
		length = uint64(be.Uint16(data[2:4]))
	case 8, 10, 12, 13:
		if len(data) < 8 || be.Uint16(data[2:4]) != 0 {
			return false, false
		}
		length = uint64(be.Uint32(data[4:8]))
	case 14:
		if len(data) < 6 {
			return false, false
		}
		length = uint64(be.Uint32(data[2:6]))
	default:
		return false, false
	}
	if length > uint64(len(data)) {
		return false, false
	}
	switch format {
	case 0:
		return true, length == 262
	case 2:
		return true, length >= 526
	case 4:
		if length < 24 || length%2 != 0 {
			return false, false
		}
		segmentsX2 := uint64(be.Uint16(data[6:8]))
		return true, segmentsX2 != 0 && segmentsX2%2 == 0 && 16+4*segmentsX2 <= length
	case 6:
		if length < 10 {
			return false, false
		}
		size := 10 + 2*uint64(be.Uint16(data[8:10]))
		// Some legacy fonts include one zero padding word in this length.
		return true, length == size || length == size+2 && sfntZeroes(data[size:length])
	case 8:
		return true, length >= 8208 && length == 8208+12*uint64(be.Uint32(data[8204:8208]))
	case 10:
		return true, length >= 20 && length == 20+2*uint64(be.Uint32(data[16:20]))
	case 12, 13:
		return true, length >= 16 && length == 16+12*uint64(be.Uint32(data[12:16]))
	case 14:
		return false, length >= 10 && length >= 10+11*uint64(be.Uint32(data[6:10]))
	}
	return false, false
}
