package apkid

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"testing"
)

func testSFNTTables(flavor string) map[string][]byte {
	be := binary.BigEndian
	head := make([]byte, 54)
	be.PutUint32(head, 0x10000)
	be.PutUint32(head[12:], 0x5f0f3cf5)
	be.PutUint16(head[18:], 1000)
	maxp := make([]byte, 6)
	be.PutUint32(maxp, 0x5000)
	be.PutUint16(maxp[4:], 1) // .notdef
	hhea := make([]byte, 36)
	be.PutUint32(hhea, 0x10000)
	be.PutUint16(hhea[4:], 800)
	be.PutUint16(hhea[10:], 500)
	be.PutUint16(hhea[18:], 1)
	be.PutUint16(hhea[34:], 1)
	hmtx := []byte{1, 244, 0, 0}
	post := make([]byte, 32)
	be.PutUint32(post, 0x30000)
	cmap := make([]byte, 12+262) // Format 0, all mapped glyphs are .notdef.
	be.PutUint16(cmap[2:], 1)
	be.PutUint16(cmap[4:], 1)
	be.PutUint32(cmap[8:], 12)
	be.PutUint16(cmap[14:], 262)
	name := []byte{0, 0, 0, 1, 0, 18, 0, 3, 0, 1, 4, 9, 0, 1, 0, 2, 0, 0, 0, 'A'}
	os2 := make([]byte, 78)
	be.PutUint16(os2[4:], 400)
	be.PutUint16(os2[6:], 5)
	tables := map[string][]byte{"head": head, "hhea": hhea, "hmtx": hmtx, "maxp": maxp,
		"OS/2": os2, "cmap": cmap, "name": name, "post": post}
	if flavor == "\x00\x01\x00\x00" {
		tables["maxp"] = append(maxp, make([]byte, 26)...)
		be.PutUint32(tables["maxp"], 0x10000)
		tables["glyf"] = make([]byte, 12) // No contours or instructions.
		tables["loca"] = []byte{0, 0, 0, 6}
	} else {
		tables["CFF "] = []byte{
			1, 0, 4, 1, // Header.
			0, 1, 1, 1, 2, 'A', // Name INDEX.
			0, 1, 1, 1, 3, 139 + 21, 17, // Top DICT INDEX: CharStrings at 21.
			0, 0, 0, 0, // Empty String and Global Subr indexes.
			0, 1, 1, 1, 2, 14, // CharStrings INDEX: one endchar glyph.
		}
	}
	return tables
}

func testSFNTMeta(size int) []byte {
	// One OpenType metadata record containing application-defined data.
	data := make([]byte, 28+size)
	be := binary.BigEndian
	be.PutUint32(data, 1)
	be.PutUint32(data[12:], 1)
	copy(data[16:], "test")
	be.PutUint32(data[20:], 28)
	be.PutUint32(data[24:], uint32(size))
	copy(data[28:], mediaNoise(size))
	return data
}

func testSFNTFile(flavor string, tables map[string][]byte) []byte {
	count := len(tables)
	selector := bits.Len(uint(count)) - 1
	searchRange := 16 << selector
	font := make([]byte, 12+16*count)
	copy(font, flavor)
	be := binary.BigEndian
	be.PutUint16(font[4:], uint16(count))
	be.PutUint16(font[6:], uint16(searchRange))
	be.PutUint16(font[8:], uint16(selector))
	be.PutUint16(font[10:], uint16(16*count-searchRange))
	keys := make([]string, 0, count)
	for key := range tables {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var adjust int
	for i, key := range keys {
		data := tables[key]
		record := font[12+16*i : 28+16*i]
		copy(record, key)
		be.PutUint32(record[4:], testSFNTSum(data))
		be.PutUint32(record[8:], uint32(len(font)))
		be.PutUint32(record[12:], uint32(len(data)))
		if key == "head" {
			adjust = len(font) + 8
		}
		font = append(font, data...)
		for len(font)%4 != 0 {
			font = append(font, 0)
		}
	}
	be.PutUint32(font[adjust:], 0xb1b0afba-testSFNTSum(font))
	return font
}

func testSFNTSum(data []byte) uint32 {
	padded := make([]byte, (len(data)+3)&^3)
	copy(padded, data)
	var sum uint32
	for offset := 0; offset < len(padded); offset += 4 {
		sum += binary.BigEndian.Uint32(padded[offset : offset+4])
	}
	return sum
}

func TestEncryptedAssetFonts(t *testing.T) {
	tt, cff := "\x00\x01\x00\x00", "OTTO"
	ttTables, cffTables := testSFNTTables(tt), testSFNTTables(cff)
	ttTables["meta"], cffTables["meta"] = testSFNTMeta(66<<10), testSFNTMeta(66<<10)
	ttf, otf := testSFNTFile(tt, ttTables), testSFNTFile(cff, cffTables)
	fake := mediaNoise(64 << 10)
	copy(fake, tt)
	woff2 := mediaNoise(64 << 10)
	copy(woff2, "wOF2")
	badChecksum := bytes.Clone(ttf)
	badChecksum[len(badChecksum)-1] ^= 1
	badLoca := testSFNTTables(tt)
	badLoca["meta"] = testSFNTMeta(66 << 10)
	binary.BigEndian.PutUint16(badLoca["loca"][2:], 0xffff)
	badCFF := testSFNTTables(cff)
	badCFF["meta"] = testSFNTMeta(66 << 10)
	badCFF["CFF "][15]++ // CharStrings no longer points to the start of its INDEX.
	for _, tc := range []struct {
		name, want string
		data       []byte
	}{
		{"font.TTF", "", ttf},
		{"font.otf", "", otf},
		{"true-type-in-opentype.otf", "", ttf},
		{"cff-in-ttf.ttf", "entropy=", otf},
		{"font.bin", "entropy=", ttf},
		{"magic-only.ttf", "entropy=", fake},
		{"woff2-still-opaque.woff2", "entropy=", woff2},
		{"bad-checksum.ttf", "entropy=", badChecksum},
		{"truncated.ttf", "entropy=", ttf[:len(ttf)-1]},
		{"bad-loca.ttf", "entropy=", testSFNTFile(tt, badLoca)},
		{"bad-cff.otf", "entropy=", testSFNTFile(cff, badCFF)},
		{"appended.ttf", fmt.Sprintf("media ends at offset %d", len(ttf)), append(bytes.Clone(ttf), mediaNoise(4<<10)...)},
		{"appended.otf", fmt.Sprintf("media ends at offset %d", len(otf)), append(bytes.Clone(otf), mediaNoise(4<<10)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if entropy := ShannonEntropy(tc.data[:64<<10]); entropy < 7.8 {
				t.Fatalf("fixture did not exercise old entropy detector: %.2f", entropy)
			}
			evidence := encryptedAssetEvidence("assets/"+tc.name, tc.data)
			if tc.want == "" && evidence != "" || tc.want != "" && !strings.Contains(evidence, tc.want) {
				t.Fatalf("evidence %q, want %q", evidence, tc.want)
			}
		})
	}
}

func TestSFNTCFF2(t *testing.T) {
	tables := testSFNTTables("OTTO")
	delete(tables, "CFF ")
	tables["CFF2"] = []byte{
		2, 0, 5, 0, 5, // Header and Top DICT length.
		139 + 14, 17, 139 + 21, 12, 36, // CharStrings at 14; FDArray at 21.
		0, 0, 0, 0, // Empty Global Subr INDEX.
		0, 0, 0, 1, 1, 1, 1, // CharStrings INDEX: one empty glyph.
		0, 0, 0, 1, 1, 1, 1, // FDArray INDEX: one empty Font DICT.
	}
	font := testSFNTFile("OTTO", tables)
	if end := matchingMediaEnd("font.otf", font); end != len(font) {
		t.Fatalf("CFF2 font: got %d, want %d", end, len(font))
	}
	tables["CFF2"][7] = 139 + 14 // FDArray must not overlap CharStrings.
	if end := matchingMediaEnd("font.otf", testSFNTFile("OTTO", tables)); end != 0 {
		t.Fatalf("overlapping CFF2 indexes yielded boundary %d", end)
	}
}

func TestSFNTLegacyCmapPadding(t *testing.T) {
	// One glyph ID and one padding word, as emitted by legacy encoders.
	data := []byte{0, 6, 0, 14, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}
	if mapping, valid := sfntCmapSubtable(data); !mapping || !valid {
		t.Fatal("format 6 cmap with zero padding was rejected")
	}
	data[13] = 1
	if _, valid := sfntCmapSubtable(data); valid {
		t.Fatal("format 6 cmap with nonzero padding was accepted")
	}
}

func TestSFNTTableDirectoryBoundaries(t *testing.T) {
	const tt = "\x00\x01\x00\x00"
	font := testSFNTFile(tt, testSFNTTables(tt))
	if got := matchingMediaEnd("font.ttf", font); got != len(font) {
		t.Fatalf("valid font: got %d, want %d", got, len(font))
	}
	be := binary.BigEndian
	for name, mutate := range map[string]func([]byte){
		"out of bounds offset": func(b []byte) { be.PutUint32(b[20:], 0xfffffffc) },
		"out of bounds length": func(b []byte) { be.PutUint32(b[24:], 0xffffffff) },
		"duplicate tag":        func(b []byte) { copy(b[28:32], b[12:16]) },
		"overlapping tables":   func(b []byte) { copy(b[36:40], b[20:24]) },
		"unaligned table":      func(b []byte) { b[23]++ },
		"directory exceeds cap": func(b []byte) {
			be.PutUint16(b[4:], 0xffff)
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := bytes.Clone(font)
			mutate(bad)
			if end := matchingMediaEnd("font.ttf", bad); end != 0 {
				t.Fatalf("invalid font yielded boundary %d", end)
			}
		})
	}
}
