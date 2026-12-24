package apkloader

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A small ELF32 has independent Thumb function, ARM PLT and relocation
// metadata. Nothing depends on the real sample's code layout or endpoint.
func nativeARMCallFixture() []byte {
	data := make([]byte, 0x300+8*40)
	copy(data, []byte{0x7f, 'E', 'L', 'F', 1, 1, 1})
	o := binary.LittleEndian
	o.PutUint16(data[16:], uint16(elf.ET_DYN))
	o.PutUint16(data[18:], uint16(elf.EM_ARM))
	o.PutUint32(data[20:], 1)
	o.PutUint32(data[24:], 0x400101)
	o.PutUint32(data[32:], 0x300)
	o.PutUint16(data[40:], 52)
	o.PutUint16(data[46:], 40)
	o.PutUint16(data[48:], 8)
	section := func(index int, kind elf.SectionType, flags elf.SectionFlag, address, offset, size, link, entry uint32) {
		h := data[0x300+index*40:]
		o.PutUint32(h[4:], uint32(kind))
		o.PutUint32(h[8:], uint32(flags))
		o.PutUint32(h[12:], address)
		o.PutUint32(h[16:], offset)
		o.PutUint32(h[20:], size)
		o.PutUint32(h[24:], link)
		o.PutUint32(h[32:], 4)
		o.PutUint32(h[36:], entry)
	}
	section(1, elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, 0x400100, 0x100, 32, 0, 0)
	section(2, elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, 0x400180, 0x180, 12, 0, 0)
	section(3, elf.SHT_DYNSYM, elf.SHF_ALLOC, 0x400200, 0x200, 48, 4, 16)
	section(4, elf.SHT_STRTAB, elf.SHF_ALLOC, 0x400240, 0x240, 16, 0, 0)
	section(5, elf.SHT_REL, elf.SHF_ALLOC, 0x400260, 0x260, 16, 3, 8)
	section(6, elf.SHT_SYMTAB, 0, 0, 0x280, 64, 7, 16)
	section(7, elf.SHT_STRTAB, 0, 0, 0x2c0, 12, 0, 0)
	copy(data[0x100:], []byte{0x40, 0xf2, 0x81, 0x10, 0x79, 0x44}) // MOVW r0,#385; ADD r1,pc
	nativeARMEncodeBLX(data[0x106:], 0x400106, 0x400180)
	o.PutUint16(data[0x10a:], 0x4770) // BX lr
	// Derive the GOT address from instructions, without a conventional slot index.
	o.PutUint32(data[0x180:], 0xe28fc000)
	o.PutUint32(data[0x184:], 0xe28cc000)
	o.PutUint32(data[0x188:], 0xe5bcf148) // GOT 0x4002d0 = PLT + PC bias + 0x148
	copy(data[0x240:], []byte("\x00syscall\x00getpid\x00"))
	for i, name := range []uint32{1, 9} {
		s := data[0x200+(i+1)*16:]
		o.PutUint32(s, name)
		s[12] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC)
	}
	// An unrelated relocation comes first, so ordering cannot identify syscall.
	o.PutUint32(data[0x260:], 0x4002d4)
	o.PutUint32(data[0x264:], 2<<8|uint32(elf.R_ARM_JUMP_SLOT))
	o.PutUint32(data[0x268:], 0x4002d0)
	o.PutUint32(data[0x26c:], 1<<8|uint32(elf.R_ARM_JUMP_SLOT))
	sym := data[0x290:]
	o.PutUint32(sym, 1)
	o.PutUint32(sym[4:], 0x400101)
	o.PutUint32(sym[8:], 32)
	sym[12] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC)
	o.PutUint16(sym[14:], 1)
	for i, name := range []uint32{6, 9} {
		sym := data[0x2a0+i*16:]
		o.PutUint32(sym, name)
		o.PutUint32(sym[4:], 0x400100+uint32(i)*32)
		o.PutUint16(sym[14:], 1)
	}
	copy(data[0x2c0:], []byte("\x00main\x00$t\x00$d\x00"))
	return data
}

func nativeARMEncodeBLX(dst []byte, site, target uint32) {
	imm := uint32(int32(target)-int32((site+4)&^3)) & 0x1ffffff
	s, i1, i2 := (imm>>24)&1, (imm>>23)&1, (imm>>22)&1
	j1, j2 := (^(i1 ^ s))&1, (^(i2 ^ s))&1
	binary.LittleEndian.PutUint16(dst, uint16(0xf000|s<<10|((imm>>12)&0x3ff)))
	binary.LittleEndian.PutUint16(dst[2:], uint16(0xc000|j1<<13|j2<<11|((imm>>1)&0x7fe)))
}

func nativeARMFixtureReport(t *testing.T, data []byte) *NativeScanReport {
	t.Helper()
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	report := &NativeScanReport{}
	scanELFARMSyscalls(report, f, data)
	return report
}

func TestARMThumbMemfdCreateSyscallCallsite(t *testing.T) {
	r := nativeARMFixtureReport(t, nativeARMCallFixture())
	if len(r.Findings) != 1 {
		t.Fatalf("want one statically resolved call, got %+v", r.Findings)
	}
	f := r.Findings[0]
	if f.ID != "arm-syscall-memfd-create" || f.Assessment != "capability" || f.Severity != "info" ||
		f.FileOffset == nil || *f.FileOffset != 0x106 || !strings.Contains(f.Evidence, "385 = memfd_create") ||
		!strings.Contains(f.Evidence, "VA 0x400106") {
		t.Fatalf("lost evidence or overclaimed capability: %+v", f)
	}
}

func TestARMThumbSyscallRequiresCodeAndResolvedArgument(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"wrong syscall", func(b []byte) { b[0x102] = 0x80 }},
		{"wrong PLT import", func(b []byte) { binary.LittleEndian.PutUint32(b[0x26c:], 2<<8|uint32(elf.R_ARM_JUMP_SLOT)) }},
		{"wrong GOT address", func(b []byte) { b[0x188]++ }},
		{"R0 clobber", func(b []byte) { binary.LittleEndian.PutUint16(b[0x104:], 0x2000) }},
		{"intervening branch", func(b []byte) { binary.LittleEndian.PutUint16(b[0x104:], 0xe000) }},
		{"unknown instruction", func(b []byte) { binary.LittleEndian.PutUint16(b[0x104:], 0xde00) }},
		{"data only", func(b []byte) { binary.LittleEndian.PutUint32(b[0x300+40+8:], uint32(elf.SHF_ALLOC)) }},
		{"not function", func(b []byte) { b[0x290+12] = byte(elf.STT_OBJECT) }},
		{"function outside section", func(b []byte) { b[0x294] = 0x1f }},
		{"no mapping", func(b []byte) { b[0x2a0] = 0 }},
		{"literal inside function", func(b []byte) { b[0x2c0+7] = 'd' }},
		{"call outside Thumb interval", func(b []byte) { binary.LittleEndian.PutUint32(b[0x2b4:], 0x400106) }},
		{"second halfword candidate", func(b []byte) {
			copy(b[0x102:0x10c], b[0x100:0x10a])
			binary.LittleEndian.PutUint16(b[0x100:], 0xf000) // start of a separate Thumb-2 instruction
			nativeARMEncodeBLX(b[0x108:], 0x400108, 0x400180)
		}},
		{"other arch", func(b []byte) { binary.LittleEndian.PutUint16(b[18:], uint16(elf.EM_386)) }},
		{"non PLT target", func(b []byte) { nativeARMEncodeBLX(b[0x106:], 0x400106, 0x400184) }},
		{"Thumb BL to ARM PLT", func(b []byte) {
			// Same numeric destination as BLX, but BL stays in Thumb state.
			nativeARMEncodeBLX(b[0x106:], 0x400106, 0x40017e)
			binary.LittleEndian.PutUint16(b[0x108:], binary.LittleEndian.Uint16(b[0x108:])|0x1001)
		}},
		{"conditional MOVW", func(b []byte) {
			copy(b[0x102:0x10c], b[0x100:0x10a])
			binary.LittleEndian.PutUint16(b[0x100:], 0xbf08) // IT EQ
			nativeARMEncodeBLX(b[0x108:], 0x400108, 0x400180)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := nativeARMCallFixture()
			tc.mutate(data)
			if r := nativeARMFixtureReport(t, data); len(r.Findings) != 0 {
				t.Fatalf("unproven call reported: %+v", r.Findings)
			}
		})
	}
}

func TestARMThumbSyscallMalformedMetadataIsBounded(t *testing.T) {
	data := nativeARMCallFixture()
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for n := 0; n < len(data); n++ {
		r := &NativeScanReport{}
		scanELFARMSyscalls(r, f, data[:n])
	}
	// Offset addition and attacker-controlled symbol sizes must not wrap.
	f.Sections[1].Offset = ^uint64(0) - 0x100
	f.Sections[6].Size = ^uint64(0)
	r := &NativeScanReport{}
	scanELFARMSyscalls(r, f, data)
	if len(r.Findings) != 0 {
		t.Fatal("malformed sections produced a call")
	}
}

func TestARMSyscallLocalDownloaderSample(t *testing.T) {
	path := filepath.Join("..", "..", "..", "viruses", "080868ec6af8c58ae2c876a3f5bc3356d7fb480dd34df98ce978dbe18c160d34.elf")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Skip("optional local sample is absent")
	}
	if err != nil {
		t.Fatal(err)
	}
	r := nativeARMFixtureReport(t, data)
	if len(r.Findings) != 1 || r.Findings[0].FileOffset == nil || *r.Findings[0].FileOffset != 0x932 {
		t.Fatalf("static memfd syscall callsite missing: %+v", r.Findings)
	}
	if r.CodeAnalysis == nil || r.CodeAnalysis.Status != "partial" || r.CodeAnalysis.Functions == 0 || r.CodeAnalysis.UnknownInstructions == 0 {
		t.Fatalf("partial instruction coverage was hidden: %+v", r.CodeAnalysis)
	}
	want := map[uint64]string{0x882: "connect", 0x8da: "send", 0x932: "memfd_create", 0x94a: "recv", 0x96e: "write", 0x9bc: "fexecve"}
	for _, site := range r.CodeAnalysis.CallSites {
		if name, ok := want[site.Address]; ok && site.Name == name && site.FileOffset == site.Address {
			delete(want, site.Address)
		}
	}
	if len(want) > 0 {
		t.Fatalf("missing local call identities: %v; got %+v", want, r.CodeAnalysis.CallSites)
	}
}
