package apkloader

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

type nativeRATTestSymbol struct {
	name     string
	imported bool
}

// A real dynamic symbol table distinguishes imports/exports from loose names.
// Both ELF classes and byte orders exercise the raw table reader.
func nativeRATTestELF(class elf.Class, order binary.ByteOrder, literals string, syms ...nativeRATTestSymbol) []byte {
	data := make([]byte, 256)
	copy(data, []byte{0x7f, 'E', 'L', 'F', byte(class), byte(elf.ELFDATA2LSB), 1})
	if order == binary.BigEndian {
		data[5] = byte(elf.ELFDATA2MSB)
	}
	order.PutUint16(data[16:], uint16(elf.ET_DYN))
	order.PutUint16(data[18:], uint16(elf.EM_AARCH64))
	order.PutUint32(data[20:], 1)
	entry, header, shsize := 24, 64, 64
	if class == elf.ELFCLASS32 {
		entry, header, shsize = 16, 52, 40
		order.PutUint16(data[18:], uint16(elf.EM_ARM))
	}
	names := []byte("\x00.text\x00.rodata\x00.dynstr\x00.dynsym\x00.shstrtab\x00")
	pool := []byte{0}
	nameAt := make([]uint32, len(syms))
	for i, s := range syms {
		nameAt[i] = uint32(len(pool))
		pool = append(append(pool, s.name...), 0)
	}
	type section struct {
		name   uint32
		typ    elf.SectionType
		flags  elf.SectionFlag
		body   []byte
		offset int
	}
	sections := []section{{}, {1, elf.SHT_PROGBITS, elf.SHF_ALLOC | elf.SHF_EXECINSTR, []byte{0, 0, 0, 0}, 0},
		{7, elf.SHT_PROGBITS, elf.SHF_ALLOC, []byte(literals), 0}, {15, elf.SHT_STRTAB, elf.SHF_ALLOC, pool, 0},
		{23, elf.SHT_DYNSYM, elf.SHF_ALLOC, make([]byte, (len(syms)+1)*entry), 0}, {31, elf.SHT_STRTAB, 0, names, 0}}
	for i, s := range syms {
		raw := sections[4].body[(i+1)*entry:]
		order.PutUint32(raw, nameAt[i])
		info := byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC)
		if class == elf.ELFCLASS64 {
			raw[4] = info
			if !s.imported {
				order.PutUint16(raw[6:], 1)
				order.PutUint64(raw[8:], 0x401000)
			}
		} else {
			raw[12] = info
			if !s.imported {
				order.PutUint16(raw[14:], 1)
				order.PutUint32(raw[4:], 0x401000)
			}
		}
	}
	for i := 1; i < len(sections); i++ {
		sections[i].offset = len(data)
		data = append(data, sections[i].body...)
		for len(data)%8 != 0 {
			data = append(data, 0)
		}
	}
	shoff := len(data)
	data = append(data, make([]byte, len(sections)*shsize)...)
	for i, s := range sections {
		raw := data[shoff+i*shsize:]
		order.PutUint32(raw, s.name)
		order.PutUint32(raw[4:], uint32(s.typ))
		if class == elf.ELFCLASS64 {
			order.PutUint64(raw[8:], uint64(s.flags))
			order.PutUint64(raw[24:], uint64(s.offset))
			order.PutUint64(raw[32:], uint64(len(s.body)))
			if i == 1 {
				order.PutUint64(raw[16:], 0x401000)
			}
			if i == 4 {
				order.PutUint32(raw[40:], 3)
				order.PutUint64(raw[56:], uint64(entry))
			}
		} else {
			order.PutUint32(raw[8:], uint32(s.flags))
			order.PutUint32(raw[16:], uint32(s.offset))
			order.PutUint32(raw[20:], uint32(len(s.body)))
			if i == 1 {
				order.PutUint32(raw[12:], 0x401000)
			}
			if i == 4 {
				order.PutUint32(raw[24:], 3)
				order.PutUint32(raw[36:], uint32(entry))
			}
		}
	}
	if class == elf.ELFCLASS64 {
		order.PutUint64(data[40:], uint64(shoff))
		order.PutUint16(data[52:], uint16(header))
		order.PutUint16(data[58:], uint16(shsize))
		order.PutUint16(data[60:], uint16(len(sections)))
		order.PutUint16(data[62:], 5)
	} else {
		order.PutUint32(data[32:], uint32(shoff))
		order.PutUint16(data[40:], uint16(header))
		order.PutUint16(data[46:], uint16(shsize))
		order.PutUint16(data[48:], uint16(len(sections)))
		order.PutUint16(data[50:], 5)
	}
	return data
}

func nativeRATTestScan(t *testing.T, data []byte) *NativeScanReport {
	t.Helper()
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	report := &NativeScanReport{}
	scanNativeRATProfile(report, f, data)
	return report
}

func TestNativeRATProfileCorrelatesOneELFAndRetainsEvidence(t *testing.T) {
	for _, class := range []elf.Class{elf.ELFCLASS32, elf.ELFCLASS64} {
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			t.Run(fmt.Sprintf("%s/%s", class, order), func(t *testing.T) {
				data := nativeRATTestELF(class, order, "\x00Sec-WebSocket-Key\x00{\"action\" : \"bank_entry\"}\x00",
					nativeRATTestSymbol{"grantpt", true}, nativeRATTestSymbol{"unlockpt", true})
				report, recognized := AnalyzeNativeGo(data)
				items := nativeAuditFindings(report, "c2_rat_profile")
				if !recognized || len(items) != 1 {
					t.Fatalf("profile not integrated: %+v", report)
				}
				item := items[0]
				if item.Severity != "high" || item.Assessment != "capability" || item.Category != "malware" || len(item.ContextReferences) != 4 {
					t.Fatalf("wrong assessment/evidence: %+v", item)
				}
				for _, ref := range item.ContextReferences {
					if !bytes.Equal(data[ref.Offset:ref.Offset+uint64(len(ref.Value))], []byte(ref.Value)) || data[ref.Offset+uint64(len(ref.Value))] != 0 {
						t.Fatalf("bad source bytes: %+v", ref)
					}
				}
			})
		}
	}
}

func TestNativeRATProfileAcceptsDefinedCXXAndScreenControl(t *testing.T) {
	data := nativeRATTestELF(elf.ELFCLASS64, binary.LittleEndian, "\x00ScreenVm\x00touchtoggle\x00",
		nativeRATTestSymbol{"_ZN10term_shell10PtySession4openEv", false}, nativeRATTestSymbol{"ws_link_send_binary", false})
	items := nativeAuditFindings(nativeRATTestScan(t, data), "c2_rat_profile")
	if len(items) != 1 || len(items[0].ContextReferences) != 4 {
		t.Fatalf("C++ / screen profile missed: %+v", items)
	}
}

func TestNativeRATProfileRejectsPartialAndGenericIndicators(t *testing.T) {
	baseSymbols := []nativeRATTestSymbol{{"grantpt", true}, {"unlockpt", true}}
	for _, tc := range []struct {
		name, literals string
		syms           []nativeRATTestSymbol
	}{
		{"terminal_websocket", "\x00Sec-WebSocket-Key\x00", baseSymbols},
		{"no_terminal", "\x00Sec-WebSocket-Key\x00{\"action\":\"keylog\"}\x00", nil},
		{"no_transport", "\x00{\"action\":\"keylog\"}\x00", baseSymbols},
		{"one_pty_import", "\x00Sec-WebSocket-Key\x00{\"action\":\"keylog\"}\x00", baseSymbols[:1]},
		{"unrelated_words", "\x00Sec-WebSocket-Key\x00/path/bank_entry.cpp keylogging\x00", baseSymbols},
		{"bare_collection_word", "\x00Sec-WebSocket-Key\x00keylog\x00", baseSymbols},
		{"viewmodel_without_control", "\x00Sec-WebSocket-Key\x00ScreenVm\x00", baseSymbols},
		{"pty_names_defined_not_imported", "\x00Sec-WebSocket-Key\x00{\"action\":\"keylog\"}\x00", []nativeRATTestSymbol{{"grantpt", false}, {"unlockpt", false}}},
		{"undefined_internal_names", "\x00ScreenVm\x00touchtoggle\x00", []nativeRATTestSymbol{{"_ZN10term_shell10PtySession4openEv", true}, {"ws_link_send_binary", true}}},
		{"unterminated_action", "\x00Sec-WebSocket-Key\x00{\"action\":\"keylog\"}", baseSymbols},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := nativeRATTestELF(elf.ELFCLASS64, binary.LittleEndian, tc.literals, tc.syms...)
			if nativeReportHasID(nativeRATTestScan(t, data), "c2_rat_profile") {
				t.Fatal("partial or generic indicators produced RAT profile")
			}
		})
	}
}

func TestNativeRATProfileIgnoresMetadataAndUnlinkedNames(t *testing.T) {
	data := nativeRATTestELF(elf.ELFCLASS64, binary.LittleEndian, "\x00Sec-WebSocket-Key\x00{\"action\":\"keylog\"}\x00", nativeRATTestSymbol{"grantpt", true}, nativeRATTestSymbol{"unlockpt", true})
	shoff := binary.LittleEndian.Uint64(data[40:])
	// The same literal bytes in nonallocated/debug metadata are not code data.
	binary.LittleEndian.PutUint64(data[shoff+2*64+8:], 0)
	if nativeReportHasID(nativeRATTestScan(t, data), "c2_rat_profile") {
		t.Fatal("nonallocated metadata produced profile")
	}
	data = nativeELFFixture([]byte("\x00grantpt\x00unlockpt\x00ws_link_send_binary\x00"), []byte("\x00{\"action\":\"keylog\"}\x00"))
	shoff = binary.LittleEndian.Uint64(data[40:])
	binary.LittleEndian.PutUint64(data[shoff+2*64+8:], uint64(elf.SHF_ALLOC))
	if nativeReportHasID(nativeRATTestScan(t, data), "c2_rat_profile") {
		t.Fatal("loose dynstr names became functions")
	}
}

func TestNativeRATProfileBoundsMalformedAndOversizedInputs(t *testing.T) {
	data := nativeRATTestELF(elf.ELFCLASS64, binary.LittleEndian, "\x00"+strings.Repeat("x", 16<<10+1)+"\x00")
	report := nativeRATTestScan(t, data)
	if !nativeReportHasID(report, "c2_rat_profile_limited") || nativeReportHasID(report, "c2_rat_profile") {
		t.Fatalf("long literal coverage lost: %+v", report.Findings)
	}
	data = nativeRATTestELF(elf.ELFCLASS64, binary.LittleEndian, "\x00Sec-WebSocket-Key\x00{\"action\":\"keylog\"}\x00", nativeRATTestSymbol{"grantpt", true}, nativeRATTestSymbol{"unlockpt", true})
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Sections[4].Size = ^uint64(0)
	report = &NativeScanReport{}
	scanNativeRATProfile(report, f, data)
	if !nativeReportHasID(report, "c2_rat_profile_limited") || nativeReportHasID(report, "c2_rat_profile") {
		t.Fatalf("malformed table not bounded: %+v", report.Findings)
	}
}
