package apkloader

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"strings"
	"testing"
)

func nativeA64CallFixture() []byte {
	b := make([]byte, 0x500)
	copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	o := binary.LittleEndian
	o.PutUint16(b[16:], uint16(elf.ET_DYN))
	o.PutUint16(b[18:], uint16(elf.EM_AARCH64))
	o.PutUint32(b[20:], 1)
	o.PutUint64(b[24:], 0x100100)
	o.PutUint64(b[40:], 0x300)
	o.PutUint16(b[52:], 64)
	o.PutUint16(b[58:], 64)
	o.PutUint16(b[60:], 8)
	section := func(i int, kind elf.SectionType, flags elf.SectionFlag, va, off, size uint64, link uint32, entsize uint64) {
		h := b[0x300+i*64:]
		o.PutUint32(h[4:], uint32(kind))
		o.PutUint64(h[8:], uint64(flags))
		o.PutUint64(h[16:], va)
		o.PutUint64(h[24:], off)
		o.PutUint64(h[32:], size)
		o.PutUint32(h[40:], link)
		o.PutUint64(h[48:], 8)
		o.PutUint64(h[56:], entsize)
	}
	section(1, elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, 0x100100, 0x100, 32, 0, 0)
	section(2, elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, 0x100180, 0x180, 16, 0, 0)
	section(3, elf.SHT_DYNSYM, elf.SHF_ALLOC, 0x100200, 0x200, 48, 4, 24)
	section(4, elf.SHT_STRTAB, elf.SHF_ALLOC, 0x100240, 0x240, 16, 0, 0)
	section(5, elf.SHT_RELA, elf.SHF_ALLOC, 0x100260, 0x260, 24, 3, 24)
	section(6, elf.SHT_SYMTAB, 0, 0, 0x280, 72, 7, 24)
	section(7, elf.SHT_STRTAB, 0, 0, 0x2d0, 16, 0, 0)
	o.PutUint32(b[0x100:], 0xd2800000|279<<5)    // MOVZ x0,#279
	o.PutUint32(b[0x104:], 0xd2800001)           // MOVZ x1,#0 (first syscall argument)
	o.PutUint32(b[0x108:], 0x9400001e)           // BL PLT at 0x100180
	o.PutUint32(b[0x10c:], 0xd65f03c0)           // RET
	o.PutUint32(b[0x180:], 0x90000010)           // ADRP x16,0x100000
	o.PutUint32(b[0x184:], 0xf9400211|0x5e<<10)  // LDR x17,[x16,#0x2f0]
	o.PutUint32(b[0x188:], 0x91000210|0x2f0<<10) // ADD x16,x16,#0x2f0
	o.PutUint32(b[0x18c:], 0xd61f0220)           // BR x17
	copy(b[0x240:], "\x00syscall\x00getpid\x00")
	o.PutUint32(b[0x218:], 1)
	b[0x21c] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC)
	o.PutUint64(b[0x260:], 0x1002f0)
	o.PutUint64(b[0x268:], 1<<32|uint64(elf.R_AARCH64_JUMP_SLOT))
	sym := b[0x298:]
	o.PutUint32(sym, 1)
	sym[4] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC)
	o.PutUint16(sym[6:], 1)
	o.PutUint64(sym[8:], 0x100100)
	o.PutUint64(sym[16:], 32)
	// Mapping symbol slot is empty initially; A64 function metadata suffices.
	copy(b[0x2d0:], "\x00main\x00$x\x00$d\x00")
	return b
}

func TestARMA64PLTResolvesOperandsAndKnownZero(t *testing.T) {
	r := nativeARMFixtureReport(t, nativeA64CallFixture())
	if len(r.Findings) != 1 || r.CodeAnalysis == nil || len(r.CodeAnalysis.CallSites) != 1 {
		t.Fatalf("missing A64 syscall: %+v", r)
	}
	s := r.CodeAnalysis.CallSites[0]
	if s.Address != 0x100108 || s.FileOffset != 0x108 || s.Target != 0x100180 || s.Name != "memfd_create" ||
		s.Number == nil || *s.Number != 279 || s.ABI != "aarch64-linux" || len(s.Arguments) != 6 || !s.Arguments[0].Known || s.Arguments[0].Value != 0 {
		t.Fatalf("incorrect A64 call identity/arguments: %+v", s)
	}
}

func TestARMA64PLTRejectsUnprovenImportIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"wrong GOT", func(b []byte) { binary.LittleEndian.PutUint64(b[0x260:], 0x1002f8) }},
		{"wrong relocation", func(b []byte) { binary.LittleEndian.PutUint64(b[0x268:], 1<<32|uint64(elf.R_AARCH64_GLOB_DAT)) }},
		{"defined syscall", func(b []byte) { binary.LittleEndian.PutUint16(b[0x21e:], 1) }},
		{"different import", func(b []byte) { binary.LittleEndian.PutUint32(b[0x218:], 9) }},
		{"wrong ADD", func(b []byte) { binary.LittleEndian.PutUint32(b[0x188:], 0x91000210|0x2f8<<10) }},
		{"wrong BR", func(b []byte) { binary.LittleEndian.PutUint32(b[0x18c:], 0xd61f0200) }},
		{"unknown before call", func(b []byte) { binary.LittleEndian.PutUint32(b[0x104:], 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := nativeA64CallFixture()
			tc.mutate(b)
			if r := nativeARMFixtureReport(t, b); len(r.Findings) != 0 {
				t.Fatalf("unproven syscall: %+v", r.Findings)
			}
		})
	}
}

func TestARMA64PLTCheckedPageArithmetic(t *testing.T) {
	for _, tc := range []struct {
		name  string
		va    uint64
		pages int64
		valid bool
	}{
		{"positive page", 0x100180, 1, true},
		{"negative page", 0x100180, -1, true},
		{"high VA", 0xffff000000001180, 0, true},
		{"cross signed boundary", 0x7ffffffffffff180, 1, true},
		{"address underflow", 0x180, -1, false},
		{"address overflow", 0xfffffffffffff180, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := nativeA64CallFixture()
			f, err := elf.NewFile(bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			f.Sections[2].Addr = tc.va
			imm := uint32(tc.pages) & 0x1fffff
			binary.LittleEndian.PutUint32(b[0x180:], 0x90000010|(imm&3)<<29|(imm>>2)<<5)
			got := (tc.va &^ 4095) + uint64(tc.pages*4096) + 0x2f0
			binary.LittleEndian.PutUint64(b[0x260:], got)
			resolved := nativeARMPLTImports(f, b)[tc.va]
			if (resolved == "syscall") != tc.valid {
				t.Fatalf("page arithmetic: got=%q wantValid=%t", resolved, tc.valid)
			}
		})
	}
}

func TestARMRawSyscallsAndExecutionCapability(t *testing.T) {
	for _, arch := range []string{"ARM", "A64"} {
		t.Run(arch, func(t *testing.T) {
			b := nativeARMCallFixture()
			if arch == "ARM" {
				b[0x2c0+7] = 'a'
				binary.LittleEndian.PutUint32(b[0x100:], 0xe3007181) // MOVW r7,#385
				binary.LittleEndian.PutUint32(b[0x104:], 0xe3a00000) // MOV r0,#0
				binary.LittleEndian.PutUint32(b[0x108:], 0xef000000) // SVC #0
				binary.LittleEndian.PutUint32(b[0x10c:], 0xe3a0700b) // MOV r7,#11
				binary.LittleEndian.PutUint32(b[0x110:], 0xef000000)
			} else {
				b = nativeA64CallFixture()
				binary.LittleEndian.PutUint32(b[0x100:], 0xd2800008|279<<5) // MOVZ x8,#279
				binary.LittleEndian.PutUint32(b[0x104:], 0xd2800000)
				binary.LittleEndian.PutUint32(b[0x108:], 0xd4000001)
				binary.LittleEndian.PutUint32(b[0x10c:], 0xd2800008|221<<5)
				binary.LittleEndian.PutUint32(b[0x110:], 0xd4000001)
			}
			r := nativeARMFixtureReport(t, b)
			if r.CodeAnalysis == nil || len(r.CodeAnalysis.CallSites) != 2 || len(r.Findings) != 2 {
				t.Fatalf("raw SVC missing: %+v", r)
			}
			if r.CodeAnalysis.CallSites[0].Name != "memfd_create" || r.CodeAnalysis.CallSites[1].Name != "execve" ||
				!r.CodeAnalysis.CallSites[0].Arguments[0].Known || r.CodeAnalysis.CallSites[0].Arguments[0].Value != 0 {
				t.Fatalf("raw SVC arguments/identity: %+v", r.CodeAnalysis.CallSites)
			}
			if r.Findings[1].Severity != "high" || r.Findings[1].Assessment != "capability" || strings.Contains(r.Findings[1].Description, "confirmed execution") {
				t.Fatalf("wrong execution assessment: %+v", r.Findings[1])
			}
		})
	}
}

func TestARMCodeMetadataAndConflictingMappings(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"no function", func(b []byte) { b[0x29c] = byte(elf.STT_OBJECT) }},
		{"data mapping", func(b []byte) { b[0x2d7] = 'd' }},
		{"function before first mapping", func(b []byte) { binary.LittleEndian.PutUint64(b[0x2b8:], 0x100120) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := nativeA64CallFixture()
			// Activate the A64 $x mapping symbol.
			binary.LittleEndian.PutUint32(b[0x2b0:], 6)
			binary.LittleEndian.PutUint16(b[0x2b6:], 1)
			binary.LittleEndian.PutUint64(b[0x2b8:], 0x100100)
			tc.mutate(b)
			r := nativeARMFixtureReport(t, b)
			if len(r.Findings) != 0 || r.CodeAnalysis.Status != "unavailable" {
				t.Fatalf("metadata should disable instruction pass: %+v", r)
			}
		})
	}
	// Equal-address ARM/Thumb or code/data mappings are ambiguous in either order.
	for _, mode := range []byte{'a', 'd', 't'} {
		b := nativeARMCallFixture()
		b[0x2ca] = mode
		binary.LittleEndian.PutUint32(b[0x2b4:], 0x400100)
		r := nativeARMFixtureReport(t, b)
		if mode == 't' && len(r.Findings) != 1 {
			t.Fatalf("duplicate identical mapping lost: %+v", r)
		}
		if mode != 't' && len(r.Findings) != 0 {
			t.Fatalf("conflicting mapping accepted: %+v", r)
		}
	}
}

func TestARMInstructionRangesRejectWrappedOffsets(t *testing.T) {
	for _, b := range [][]byte{nativeARMCallFixture(), nativeA64CallFixture()} {
		f, err := elf.NewFile(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		for _, compressed := range []bool{false, true} {
			f.Sections[1].Offset = ^uint64(0) - 0x10
			if compressed {
				f.Sections[1].Offset = 0x100
				f.Sections[1].Flags |= elf.SHF_COMPRESSED
			}
			r := &NativeScanReport{}
			scanELFARMCode(r, f, b)
			if len(r.Findings) != 0 || r.CodeAnalysis.Status != "unavailable" {
				t.Fatalf("wrapped/compressed file range accepted: %+v", r)
			}
		}
		f.Close()
	}
}

func TestARMA64UnreadableMappingsCannotBecomeCode(t *testing.T) {
	b := nativeA64CallFixture()
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Sections[6].Size = 4<<20 + 24
	r := &NativeScanReport{}
	scanELFARMCode(r, f, b)
	if len(r.Findings) != 0 || r.CodeAnalysis.Status != "unavailable" || !r.CodeAnalysis.LimitReached {
		t.Fatalf("unreadable mapping table silently ignored: %+v", r)
	}
}

func TestARMCodeCallsitesAndFindingsAreBounded(t *testing.T) {
	b := nativeA64CallFixture()
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const calls = 300
	b = append(b, make([]byte, calls*8)...)
	f.Sections[1].Offset = 0x500
	f.Sections[1].Size = calls * 8
	binary.LittleEndian.PutUint64(b[0x2a8:], calls*8)
	for i := 0; i < calls; i++ {
		binary.LittleEndian.PutUint32(b[0x500+i*8:], 0xd2800008|279<<5)
		binary.LittleEndian.PutUint32(b[0x504+i*8:], 0xd4000001)
	}
	r := &NativeScanReport{}
	scanELFARMCode(r, f, b)
	if len(r.Findings) != nativeARMMaxCallSites || len(r.CodeAnalysis.CallSites) != nativeARMMaxCallSites || !r.CodeAnalysis.LimitReached {
		t.Fatalf("unbounded or missing callsite output: findings=%d code=%+v", len(r.Findings), r.CodeAnalysis)
	}
}
