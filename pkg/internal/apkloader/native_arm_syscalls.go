package apkloader

import (
	"debug/elf"
	"encoding/binary"
	"math/bits"
	"sort"
)

// scanELFARMSyscalls runs the Go ARM/Thumb/AArch64 instruction pass.
func scanELFARMSyscalls(rep *NativeScanReport, f *elf.File, data []byte) {
	scanELFARMCode(rep, f, data)
}

type nativeARMMapping struct {
	address uint64
	mode    byte
}

// ELF ARM mapping symbols distinguish Thumb instructions from ARM code and
// literal pools, even when both occur inside one STT_FUNC range. Without a
// mapping interval, instruction-pattern recovery is deliberately skipped.
func nativeARMMappingSymbols(f *elf.File, data []byte) (map[int][]nativeARMMapping, bool) {
	out := make(map[int][]nativeARMMapping)
	count := 0
	for _, table := range f.Sections {
		width := 16
		if f.Class == elf.ELFCLASS64 {
			width = 24
		}
		if table.Type != elf.SHT_SYMTAB && table.Type != elf.SHT_DYNSYM {
			continue
		}
		if table.Entsize != uint64(width) ||
			int(table.Link) >= len(f.Sections) || f.Sections[table.Link].Type != elf.SHT_STRTAB {
			return nil, true
		}
		raw, ok := nativeARMSectionData(table, data, 4<<20)
		names, namesOK := nativeARMSectionData(f.Sections[table.Link], data, 8<<20)
		if !ok || !namesOK || len(raw)%width != 0 {
			return nil, true
		}
		count += len(raw) / width
		if count > 1<<18 {
			return nil, true
		}
		for p := width; p+width <= len(raw); p += width {
			sym := raw[p : p+width]
			name := uint64(binary.LittleEndian.Uint32(sym))
			info, section := sym[12], int(binary.LittleEndian.Uint16(sym[14:]))
			address := uint64(binary.LittleEndian.Uint32(sym[4:]))
			if width == 24 {
				info, section = sym[4], int(binary.LittleEndian.Uint16(sym[6:]))
				address = binary.LittleEndian.Uint64(sym[8:])
			}
			if name >= uint64(len(names)) || uint64(len(names))-name < 3 || names[name] != '$' ||
				(names[name+1] != 't' && names[name+1] != 'a' && names[name+1] != 'd' && names[name+1] != 'x') || (names[name+2] != 0 && names[name+2] != '.') ||
				elf.ST_TYPE(info) != elf.STT_NOTYPE {
				continue
			}
			if section == 0 || section >= len(f.Sections) {
				continue
			}
			sec := f.Sections[section]
			if address < sec.Addr || address-sec.Addr > sec.Size || (names[name+1] == 't' && address&1 != 0) {
				continue
			}
			out[section] = append(out[section], nativeARMMapping{address, names[name+1]})
		}
	}
	for section := range out {
		sort.Slice(out[section], func(i, j int) bool {
			return out[section][i].address < out[section][j].address
		})
		// Conflicting code/data or instruction-mode metadata must not select
		// whichever equal-address symbol happens to sort last.
		merged := out[section][:0]
		for _, mapping := range out[section] {
			if len(merged) > 0 && merged[len(merged)-1].address == mapping.address {
				if merged[len(merged)-1].mode != mapping.mode {
					merged[len(merged)-1].mode = 'd'
				}
				continue
			}
			merged = append(merged, mapping)
		}
		out[section] = merged
	}
	return out, false
}

func nativeARMRotatedImm(word uint32) uint32 {
	return bits.RotateLeft32(word&255, -2*int((word>>8)&15))
}

func nativeARMSectionData(sec *elf.Section, data []byte, limit uint64) ([]byte, bool) {
	if sec == nil || sec.Size > limit || sec.Flags&elf.SHF_COMPRESSED != 0 || sec.Type == elf.SHT_NOBITS {
		return nil, false
	}
	return nativeARMFileBytes(data, sec.Offset, sec.Size)
}

func nativeARMFileBytes(data []byte, offset, size uint64) ([]byte, bool) {
	if offset > uint64(len(data)) || size > uint64(len(data))-offset {
		return nil, false
	}
	return data[offset : offset+size], true
}
