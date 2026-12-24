package apkloader

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"strings"
	"testing"
)

func nativeOverlayFixture(class elf.Class, order binary.ByteOrder) []byte {
	data := make([]byte, 448)
	copy(data, []byte{0x7f, 'E', 'L', 'F', byte(class), byte(elf.ELFDATA2LSB), 1})
	if order == binary.BigEndian {
		data[5] = byte(elf.ELFDATA2MSB)
	}
	order.PutUint16(data[16:], uint16(elf.ET_DYN))
	order.PutUint16(data[18:], uint16(elf.EM_AARCH64))
	order.PutUint32(data[20:], 1)
	if class == elf.ELFCLASS64 {
		order.PutUint64(data[32:], 64)
		order.PutUint64(data[40:], 256)
		order.PutUint16(data[52:], 64)
		order.PutUint16(data[54:], 56)
		order.PutUint16(data[56:], 1)
		order.PutUint16(data[58:], 64)
		order.PutUint16(data[60:], 3)
		order.PutUint32(data[64:], uint32(elf.PT_LOAD))
		order.PutUint32(data[68:], uint32(elf.PF_R|elf.PF_X))
		order.PutUint64(data[96:], 240)
		order.PutUint64(data[104:], 240)
		order.PutUint32(data[256+64+4:], uint32(elf.SHT_PROGBITS))
		order.PutUint64(data[256+64+24:], 128)
		order.PutUint64(data[256+64+32:], 64)
		order.PutUint32(data[256+128+4:], uint32(elf.SHT_NOBITS))
		order.PutUint64(data[256+128+24:], 192)
		order.PutUint64(data[256+128+32:], 1<<30)
	} else {
		data = data[:376]
		order.PutUint32(data[28:], 52)
		order.PutUint32(data[32:], 256)
		order.PutUint16(data[40:], 52)
		order.PutUint16(data[42:], 32)
		order.PutUint16(data[44:], 1)
		order.PutUint16(data[46:], 40)
		order.PutUint16(data[48:], 3)
		order.PutUint32(data[52:], uint32(elf.PT_LOAD))
		order.PutUint32(data[68:], 240)
		order.PutUint32(data[72:], 240)
		order.PutUint32(data[76:], uint32(elf.PF_R|elf.PF_X))
		order.PutUint32(data[256+40+4:], uint32(elf.SHT_PROGBITS))
		order.PutUint32(data[256+40+16:], 128)
		order.PutUint32(data[256+40+20:], 64)
		order.PutUint32(data[256+80+4:], uint32(elf.SHT_NOBITS))
		order.PutUint32(data[256+80+16:], 192)
		order.PutUint32(data[256+80+20:], 1<<30)
	}
	return data
}

func nativeOverlayScan(t *testing.T, data []byte) *NativeScanReport {
	t.Helper()
	f, _, err := openNativeELF(data)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	report := &NativeScanReport{}
	scanNativeELFTrailingOverlay(report, f, data)
	return report
}

func TestNativeELFTrailingOverlayFormatsAndBoundary(t *testing.T) {
	for _, class := range []elf.Class{elf.ELFCLASS32, elf.ELFCLASS64} {
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			t.Run(class.String()+"/"+order.String(), func(t *testing.T) {
				base := nativeOverlayFixture(class, order)
				data := append(append([]byte(nil), base...), nativeAuditAlphabet((64<<10)+1)...)
				original := append([]byte(nil), data...)
				r := nativeOverlayScan(t, data)
				if len(r.Findings) != 1 || r.Findings[0].ID != "elf_trailing_overlay" || r.Findings[0].FileOffset == nil || *r.Findings[0].FileOffset != uint64(len(base)) {
					t.Fatalf("overlay offset should follow the section table, not .bss: %+v", r.Findings)
				}
				if r.Findings[0].Severity != "medium" || r.Findings[0].Assessment != "capability" || !strings.Contains(r.Findings[0].Evidence, "overlay_coverage=complete") {
					t.Fatalf("heuristic assessment/measurement missing: %+v", r.Findings[0])
				}
				if !bytes.Equal(data, original) {
					t.Fatal("scan mutated source bytes")
				}
			})
		}
	}
	base := nativeOverlayFixture(elf.ELFCLASS64, binary.LittleEndian)
	for _, tail := range [][]byte{nil, nativeAuditAlphabet(64 << 10), make([]byte, 128<<10), bytes.Repeat([]byte{0, 1, 2, 3}, 32768)} {
		if r := nativeOverlayScan(t, append(append([]byte(nil), base...), tail...)); len(r.Findings) != 0 {
			t.Fatalf("small or low entropy tail triggered: %+v", r.Findings)
		}
	}
	// 128 symbols appear once and 64 appear twice per 256 bytes: H=7.5.
	threshold := nativeAuditAlphabet(128)
	for value := 128; value < 192; value++ {
		threshold = append(threshold, byte(value), byte(value))
	}
	tail := bytes.Repeat(threshold, 512)
	if entropy := shannonEntropy(tail); entropy != 7.5 {
		t.Fatalf("entropy threshold fixture changed: %.9f", entropy)
	}
	if r := nativeOverlayScan(t, append(append([]byte(nil), base...), tail...)); len(r.Findings) != 0 {
		t.Fatalf("entropy must exceed 7.5: %+v", r.Findings)
	}
}

func TestNativeELFTrailingOverlayIncludesAllFileBackedRanges(t *testing.T) {
	for _, role := range []string{"segment", "nonload-segment", "section", "section-table"} {
		t.Run(role, func(t *testing.T) {
			data := append(nativeOverlayFixture(elf.ELFCLASS64, binary.LittleEndian), nativeAuditAlphabet(128<<10)...)
			end := uint64(len(data))
			switch role {
			case "segment", "nonload-segment":
				if role == "nonload-segment" {
					binary.LittleEndian.PutUint32(data[64:], uint32(elf.PT_NOTE))
				}
				binary.LittleEndian.PutUint64(data[96:], end)
				binary.LittleEndian.PutUint64(data[104:], end)
			case "section":
				binary.LittleEndian.PutUint64(data[256+64+32:], end-128)
			case "section-table":
				copy(data[len(data)-192:], data[256:448])
				binary.LittleEndian.PutUint64(data[40:], end-192)
			}
			if r := nativeOverlayScan(t, data); len(r.Findings) != 0 {
				t.Fatalf("declared file bytes mistaken for an overlay: %+v", r.Findings)
			}
		})
	}
}

func TestNativeELFOverlayMalformedOriginalMetadataIsNotABoundary(t *testing.T) {
	mutations := map[string]func([]byte){
		"section-overflow":               func(data []byte) { binary.LittleEndian.PutUint64(data[256+64+24:], ^uint64(0)-100) },
		"section-truncation":             func(data []byte) { binary.LittleEndian.PutUint64(data[256+64+32:], uint64(len(data))) },
		"segment-overflow":               func(data []byte) { binary.LittleEndian.PutUint64(data[64+8:], ^uint64(0)-100) },
		"segment-truncation":             func(data []byte) { binary.LittleEndian.PutUint64(data[96:], uint64(len(data)+1)) },
		"filesz-over-memsz":              func(data []byte) { binary.LittleEndian.PutUint64(data[104:], 1) },
		"section-table-truncation":       func(data []byte) { binary.LittleEndian.PutUint64(data[40:], uint64(len(data)-64)) },
		"section-table-overflow":         func(data []byte) { binary.LittleEndian.PutUint64(data[40:], ^uint64(0)-20) },
		"program-table-overflow":         func(data []byte) { binary.LittleEndian.PutUint64(data[32:], ^uint64(0)-20) },
		"header-size":                    func(data []byte) { binary.LittleEndian.PutUint16(data[52:], 1) },
		"section-entry-size":             func(data []byte) { binary.LittleEndian.PutUint16(data[58:], 1) },
		"program-entry-size":             func(data []byte) { binary.LittleEndian.PutUint16(data[54:], 1) },
		"missing-extended-section-count": func(data []byte) { binary.LittleEndian.PutUint16(data[60:], 0) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			data := append(nativeOverlayFixture(elf.ELFCLASS64, binary.LittleEndian), nativeAuditAlphabet(128<<10)...)
			mutate(data)
			if end, ok := nativeELFFileExtent(data); ok {
				t.Fatalf("invalid metadata produced extent 0x%x", end)
			}
		})
	}
	data := append(nativeOverlayFixture(elf.ELFCLASS64, binary.LittleEndian), nativeAuditAlphabet(128<<10)...)
	binary.LittleEndian.PutUint64(data[40:], uint64(len(data)-64))
	if r := nativeOverlayScan(t, data); len(r.Findings) != 0 {
		t.Fatalf("recovered section metadata was used as an overlay boundary: %+v", r.Findings)
	}
}

func TestNativeELFOverlayStrippedAndExtendedNumbering(t *testing.T) {
	for _, class := range []elf.Class{elf.ELFCLASS32, elf.ELFCLASS64} {
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			base := nativeOverlayFixture(class, order)
			if class == elf.ELFCLASS64 {
				order.PutUint16(base[56:], 0xffff)
				order.PutUint16(base[60:], 0)
				order.PutUint16(base[62:], 0xffff)
				order.PutUint64(base[256+32:], 3)
				order.PutUint32(base[256+44:], 1)
			} else {
				order.PutUint16(base[44:], 0xffff)
				order.PutUint16(base[48:], 0)
				order.PutUint16(base[50:], 0xffff)
				order.PutUint32(base[256+20:], 3)
				order.PutUint32(base[256+28:], 1)
			}
			if end, ok := nativeELFFileExtent(base); !ok || end != uint64(len(base)) {
				t.Fatalf("extended numbering failed for %s/%s: %d, %t", class, order, end, ok)
			}
		}
	}
	base := nativeOverlayFixture(elf.ELFCLASS64, binary.LittleEndian)[:240]
	binary.LittleEndian.PutUint64(base[40:], 0)
	clear(base[58:64])
	data := append(base, nativeAuditAlphabet(128<<10)...)
	if r := nativeOverlayScan(t, data); len(r.Findings) != 1 || *r.Findings[0].FileOffset != 240 {
		t.Fatalf("sectionless valid ELF overlay missed: %+v", r.Findings)
	}
}

func TestNativeELFOverlayLargeTailDisclosesSampling(t *testing.T) {
	base := nativeOverlayFixture(elf.ELFCLASS64, binary.LittleEndian)
	data := append(base, nativeAuditAlphabet(nativeOverlayEntropyBytes+1)...)
	r := nativeOverlayScan(t, data)
	if len(r.Findings) != 1 || !strings.Contains(r.Findings[0].Evidence, "sampled_entropy=") || !strings.Contains(r.Findings[0].Evidence, "incomplete") {
		t.Fatalf("sampling coverage was not disclosed: %+v", r.Findings)
	}
	if _, measured := nativeELFOverlayEntropy(data[len(base):]); measured != nativeOverlayEntropyBytes {
		t.Fatalf("entropy work exceeded byte budget: %d", measured)
	}
}

func TestNativeELFOverlayAnalyzerIntegration(t *testing.T) {
	data := append(nativeOverlayFixture(elf.ELFCLASS64, binary.LittleEndian), nativeAuditAlphabet(128<<10)...)
	r, ok := AnalyzeNativeGo(data)
	if !ok || !nativeReportHasID(r, "elf_trailing_overlay") {
		t.Fatalf("overlay detector not wired into native scan: %+v", r)
	}
}
