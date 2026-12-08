package nativearm

import "encoding/binary"

type directBranch struct {
	target      uint64
	call        bool
	conditional bool
	ok          bool
}

func instructionWidth(code []byte, mode Mode) int {
	if mode != Thumb {
		return 4
	}
	if len(code) < 2 {
		return 0
	}
	w := binary.LittleEndian.Uint16(code)
	if w&0xf800 >= 0xe800 {
		return 4
	}
	return 2
}

func signed(value uint32, bits uint) int64 {
	return int64(int32(value<<(32-bits)) >> (32 - bits))
}

func branchJoins(code []byte, base uint64, mode Mode, maxInstructions int) map[uint64]bool {
	joins := make(map[uint64]bool)
	for offset, count := 0, 0; offset < len(code) && count < maxInstructions; count++ {
		width := instructionWidth(code[offset:], mode)
		if width == 0 || width > len(code)-offset {
			break
		}
		b := staticBranch(code[offset:offset+width], base+uint64(offset), mode)
		if b.ok && b.target >= base && b.target-base < uint64(len(code)) {
			joins[b.target] = true
		}
		offset += width
	}
	return joins
}

func staticBranch(code []byte, address uint64, mode Mode) directBranch {
	if mode == ARM {
		w := binary.LittleEndian.Uint32(code)
		if w&0xfe000000 == 0xfa000000 { // BLX immediate, switches to Thumb.
			delta := signed((w&0xffffff)<<2|((w>>24)&1)<<1, 26)
			return directBranch{uint64(uint32(int64(address+8) + delta)), true, false, true}
		}
		if w&0x0e000000 == 0x0a000000 && w>>28 != 15 {
			return directBranch{uint64(uint32(int64(address+8) + signed((w&0xffffff)<<2, 26))), w&(1<<24) != 0, w>>28 != 14, true}
		}
		return directBranch{}
	}
	if mode == AArch64 {
		w := binary.LittleEndian.Uint32(code)
		if w&0x7c000000 == 0x14000000 { // B / BL
			return directBranch{uint64(int64(address) + signed((w&0x3ffffff)<<2, 28)), w>>31 != 0, false, true}
		}
		if w&0xff000010 == 0x54000000 || w&0x7e000000 == 0x34000000 {
			return directBranch{uint64(int64(address) + signed(((w>>5)&0x7ffff)<<2, 21)), false, true, true}
		}
		if w&0x7e000000 == 0x36000000 {
			return directBranch{uint64(int64(address) + signed(((w>>5)&0x3fff)<<2, 16)), false, true, true}
		}
		return directBranch{}
	}
	a := binary.LittleEndian.Uint16(code)
	if len(code) == 2 {
		if a&0xf800 == 0xe000 {
			return directBranch{uint64(uint32(int64(address+4) + signed(uint32(a&0x7ff)<<1, 12))), false, false, true}
		}
		if a&0xf000 == 0xd000 && (a>>8)&15 < 14 {
			return directBranch{uint64(uint32(int64(address+4) + signed(uint32(a&255)<<1, 9))), false, true, true}
		}
		if a&0xf500 == 0xb100 { // CBZ / CBNZ
			return directBranch{uint64(uint32(address+4) + uint32((a>>9)&1)<<6 + uint32((a>>3)&31)<<1), false, true, true}
		}
		return directBranch{}
	}
	b := binary.LittleEndian.Uint16(code[2:])
	if a&0xf800 != 0xf000 {
		return directBranch{}
	}
	s := uint32((a >> 10) & 1)
	j1, j2 := uint32((b>>13)&1), uint32((b>>11)&1)
	i1, i2 := (^(j1 ^ s))&1, (^(j2 ^ s))&1
	if b&0xd001 == 0xc000 { // BLX: PC aligned before adding displacement.
		delta := signed(s<<24|i1<<23|i2<<22|uint32(a&0x3ff)<<12|uint32(b&0x7fe)<<1, 25)
		return directBranch{uint64(uint32(int64((address+4)&^3) + delta)), true, false, true}
	}
	if b&0xd000 == 0xd000 || b&0xd000 == 0x9000 { // BL / B.W
		delta := signed(s<<24|i1<<23|i2<<22|uint32(a&0x3ff)<<12|uint32(b&0x7ff)<<1, 25)
		return directBranch{uint64(uint32(int64(address+4) + delta)), b&0xd000 == 0xd000, false, true}
	}
	if b&0xd000 == 0x8000 && (a>>6)&15 < 14 { // B<cond>.W
		delta := signed(s<<20|j2<<19|j1<<18|uint32(a&63)<<12|uint32(b&0x7ff)<<1, 21)
		return directBranch{uint64(uint32(int64(address+4) + delta)), false, true, true}
	}
	return directBranch{}
}
