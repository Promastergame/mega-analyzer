package nativearm

import (
	"encoding/binary"
	"math/bits"
)

func (a *analyzer) thumb(code []byte) (known, block bool) {
	w := binary.LittleEndian.Uint16(code)
	branch := staticBranch(code, a.address, Thumb)
	if branch.ok {
		if branch.conditional {
			a.result.Coverage.Conditional++
		}
		if branch.call {
			targetMode := Thumb
			if len(code) == 4 && binary.LittleEndian.Uint16(code[2:])&0xd001 == 0xc000 {
				targetMode = ARM
			}
			a.call(branch.target, true, targetMode)
			return true, false
		}
		a.clear()
		return true, !branch.conditional
	}
	if len(code) == 4 {
		return a.thumbWide(w, binary.LittleEndian.Uint16(code[2:]))
	}
	if w&0xff00 == 0xbf00 {
		if w&15 != 0 { // IT: no conditional register assignment is assumed.
			a.itRemaining = 4 - bits.TrailingZeros8(uint8(w)&15)
			a.clear()
			return true, false
		}
		if w == 0xbf00 {
			return true, false
		}
		return false, false
	}
	if w&0xff87 == 0x4780 { // BLX register
		rm := uint32((w >> 3) & 15)
		if rm == 15 {
			return false, false
		}
		v := a.get(rm)
		targetMode := ARM
		if v.Value&1 != 0 {
			targetMode = Thumb
		}
		a.call(v.Value, v.Known, targetMode)
		return true, false
	}
	if w&0xff87 == 0x4700 { // BX
		a.clear()
		return true, true
	}
	if w&0xff00 == 0xdf00 { // SVC
		if w&255 == 0 {
			a.svc()
		} else {
			a.clear()
		}
		return true, false
	}
	rd := uint32(w & 7)
	switch {
	case w&0xf800 == 0x2000: // MOVS Rd,#imm8
		a.constant(uint32((w>>8)&7), uint64(w&255), true)
	case w&0xf800 == 0x3000 || w&0xf800 == 0x3800: // ADDS/SUBS Rd,#imm8
		rd = uint32((w >> 8) & 7)
		a.add(rd, rd, uint64(w&255), w&0x0800 != 0, true, false)
	case w&0xff00 == 0x4600: // MOV high register, including low-register copies
		rd = uint32(w&7 | (w>>4)&8)
		if rd == 15 {
			a.clear()
			return true, true
		}
		a.put(rd, a.get(uint32((w>>3)&15)), true)
	case w&0xff00 == 0x4400: // ADD high register; sample ADD r1,pc preserves r0
		rd = uint32(w&7 | (w>>4)&8)
		if rd == 15 {
			a.clear()
			return true, true
		}
		v, source := a.get(rd), a.get(uint32((w>>3)&15))
		v.Known = v.Known && source.Known
		v.Value += source.Value
		a.put(rd, v, true)
	case w&0xf800 == 0x1800: // ADD/SUB three-register or imm3
		rn := uint32((w >> 3) & 7)
		v := a.get(rn)
		op := Constant{Value: uint64((w >> 6) & 7), Known: true}
		if w&0x0400 == 0 {
			op = a.get(uint32((w >> 6) & 7))
		}
		v.Known = v.Known && op.Known
		if w&0x0200 != 0 {
			v.Value -= op.Value
		} else {
			v.Value += op.Value
		}
		a.put(rd, v, true)
	case w&0xf800 == 0: // LSL immediate (imm0 is a common MOVS alias)
		v := a.get(uint32((w >> 3) & 7))
		v.Value <<= (w >> 6) & 31
		a.put(rd, v, true)
	case w&0xf800 == 0xa000: // ADR (PC is word aligned)
		a.constant(uint32((w>>8)&7), ((a.address+4)&^3)+uint64(w&255)*4, true)
	case w&0xf800 == 0xa800: // ADD Rd,SP,#imm (SP is not tracked)
		a.put(uint32((w>>8)&7), Constant{}, true)
	case w&0xf800 == 0x4800: // LDR literal, memory contents are unknown
		a.put(uint32((w>>8)&7), Constant{}, true)
	case w&0xf800 == 0x2800 || w&0xff00 == 0x4500: // CMP, no register write
	case w&0xf000 == 0x6000 || w&0xf000 == 0x7000 || w&0xf000 == 0x8000:
		if w&0x0800 != 0 { // immediate-offset loads
			a.put(rd, Constant{}, true)
		}
	case w&0xf000 == 0x9000: // SP-relative LDR/STR
		if w&0x0800 != 0 {
			a.put(uint32((w>>8)&7), Constant{}, true)
		}
	case w&0xf000 == 0x5000: // register-offset LDR/STR and signed loads
		if (w>>9)&7 >= 3 {
			a.put(rd, Constant{}, true)
		}
	case w&0xfe00 == 0xb400: // PUSH, SP untracked
	case w&0xfe00 == 0xbc00: // POP
		if w&0x0100 != 0 {
			a.clear()
			return true, true
		}
		for r := uint32(0); r < 8; r++ {
			if w&(1<<r) != 0 {
				a.put(r, Constant{}, true)
			}
		}
	case w&0xff00 == 0xb000: // ADD/SUB SP,#imm
	default:
		return false, false
	}
	return true, false
}

func (a *analyzer) thumbWide(first, second uint16) (known, block bool) {
	rd := uint32((second >> 8) & 15)
	if first&0xfbf0 == 0xf240 && second&0x8000 == 0 { // MOVW
		if rd == 15 || rd == 13 {
			return false, false
		}
		a.constant(rd, uint64(thumbImm16(first, second)), true)
		return true, false
	}
	if first&0xfbf0 == 0xf2c0 && second&0x8000 == 0 { // MOVT
		if rd == 15 || rd == 13 {
			return false, false
		}
		v := a.get(rd)
		v.Value = v.Value&0xffff | uint64(thumbImm16(first, second))<<16
		a.put(rd, v, true)
		return true, false
	}
	// MOV.W Rd,Rm (unshifted ORR alias, no flags).
	if first == 0xea4f && second&0xf0f0 == 0 {
		if rd == 15 {
			return false, false
		}
		a.put(rd, a.get(uint32(second&15)), true)
		return true, false
	}
	// ADDW/SUBW immediate, without flag updates.
	if (first&0xfbf0 == 0xf200 || first&0xfbf0 == 0xf2a0) && second&0x8000 == 0 {
		if rd == 15 {
			return false, false
		}
		rn := uint32(first & 15)
		immediate := uint64(((first>>10)&1)<<11 | ((second>>12)&7)<<8 | second&255)
		if rn == 15 { // ADR.W aligns PC
			v := (a.address + 4) &^ 3
			if first&0x0080 != 0 {
				v -= immediate
			} else {
				v += immediate
			}
			a.constant(rd, v, true)
		} else {
			a.add(rd, rn, immediate, first&0x0080 != 0, true, false)
		}
		return true, false
	}
	if first == 0xe92d { // PUSH.W
		return true, false
	}
	if first == 0xe8bd { // POP.W
		if second&0x8000 != 0 {
			a.clear()
			return true, true
		}
		for r := uint32(0); r < 15; r++ {
			if second&(1<<r) != 0 {
				a.put(r, Constant{}, true)
			}
		}
		return true, false
	}
	// Unsigned immediate LDR.W/STR.W. No writeback in these encodings.
	if first&0xfff0 == 0xf8d0 || first&0xfff0 == 0xf8c0 {
		rt := uint32((second >> 12) & 15)
		if first&0x0010 != 0 {
			if rt == 15 {
				a.clear()
				return true, true
			}
			a.put(rt, Constant{}, true)
		}
		return true, false
	}
	return false, false
}

func thumbImm16(first, second uint16) uint16 {
	return (first&15)<<12 | ((first>>10)&1)<<11 | ((second>>12)&7)<<8 | second&255
}
