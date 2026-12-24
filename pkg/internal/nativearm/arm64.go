package nativearm

import "encoding/binary"

func (a *analyzer) arm64(code []byte) (known, block bool) {
	w := binary.LittleEndian.Uint32(code)
	branch := staticBranch(code, a.address, AArch64)
	if branch.ok {
		if branch.conditional {
			a.result.Coverage.Conditional++
		}
		if branch.call {
			a.call(branch.target, true, AArch64)
			return true, false
		}
		a.clear()
		return true, !branch.conditional
	}
	rd, rn, rm := w&31, (w>>5)&31, (w>>16)&31
	word32 := w>>31 == 0
	if w&0xfffffc1f == 0xd63f0000 { // BLR
		if rn == 31 {
			return false, false
		}
		v := a.get(rn)
		a.call(v.Value, v.Known, AArch64)
		return true, false
	}
	if w&0xfffffc1f == 0xd61f0000 || w&0xfffffc1f == 0xd65f0000 { // BR / RET
		a.clear()
		return true, true
	}
	if w&0xffe0001f == 0xd4000001 { // SVC #imm16
		if (w>>5)&0xffff == 0 {
			a.svc()
		} else {
			a.clear()
		}
		return true, false
	}
	if w == 0xd503201f { // NOP
		return true, false
	}
	if w&0x1f800000 == 0x12800000 { // MOVN / MOVZ / MOVK
		opcode, shift := (w>>29)&3, ((w>>21)&3)*16
		if opcode == 1 || (word32 && shift >= 32) {
			return false, false
		}
		value := uint64((w>>5)&0xffff) << shift
		switch opcode {
		case 0:
			a.constant(rd, ^value, word32)
		case 2:
			a.constant(rd, value, word32)
		case 3:
			v := a.get(rd)
			v.Value = v.Value&^(uint64(0xffff)<<shift) | value
			a.put(rd, v, word32)
		}
		return true, false
	}
	if w&0x7fe0ffe0 == 0x2a0003e0 { // MOV alias: ORR Rd,ZR,Rm,LSL #0
		a.put(rd, a.get(rm), word32)
		return true, false
	}
	if w&0x1f800000 == 0x11000000 { // ADD/SUB immediate (SP sources unknown)
		immediate := uint64((w >> 10) & 0xfff)
		if w&(1<<22) != 0 {
			immediate <<= 12
		}
		a.add(rd, rn, immediate, w&(1<<30) != 0, word32, true)
		return true, false
	}
	if w&0x1f200000 == 0x0b000000 && w&0x00c0fc00 == 0 { // unshifted ADD/SUB register
		v, source := a.get(rn), a.get(rm)
		v.Known = v.Known && source.Known
		if w&(1<<30) != 0 {
			v.Value -= source.Value
		} else {
			v.Value += source.Value
		}
		a.put(rd, v, word32)
		return true, false
	}
	if w&0x1f000000 == 0x10000000 { // ADR / ADRP
		immediate := signed(((w>>5)&0x7ffff)<<2|(w>>29)&3, 21)
		base := a.address
		if w>>31 != 0 {
			base &^= 0xfff
			immediate <<= 12
		}
		a.constant(rd, uint64(int64(base)+immediate), false)
		return true, false
	}
	return false, false
}
