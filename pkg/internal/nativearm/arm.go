package nativearm

import (
	"encoding/binary"
	"math/bits"
)

func (a *analyzer) arm(code []byte) (known, block bool) {
	w := binary.LittleEndian.Uint32(code)
	branch := staticBranch(code, a.address, ARM)
	if branch.ok {
		if branch.conditional {
			a.result.Coverage.Conditional++
			a.clear()
			return true, false
		}
		if branch.call {
			targetMode := ARM
			if w&0xfe000000 == 0xfa000000 {
				targetMode = Thumb
			}
			a.call(branch.target, true, targetMode)
			return true, false
		}
		a.clear()
		return true, true
	}
	if w>>28 != 14 {
		a.result.Coverage.Conditional++
		return false, false
	}
	rd, rn, rm := (w>>12)&15, (w>>16)&15, w&15
	if w&0x0ffffff0 == 0x012fff30 { // BLX register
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
	if w&0x0ffffff0 == 0x012fff10 { // BX (including BX lr)
		a.clear()
		return true, true
	}
	if w&0x0f000000 == 0x0f000000 { // ARM EABI uses svc #0.
		if w&0xffffff == 0 {
			a.svc()
		} else {
			a.clear()
		}
		return true, false
	}
	if w&0x0ff00000 == 0x03000000 { // MOVW
		if rd == 15 {
			return false, false
		}
		a.constant(rd, uint64(((w>>16)&15)<<12|w&0xfff), true)
		return true, false
	}
	if w&0x0ff00000 == 0x03400000 { // MOVT
		if rd == 15 {
			return false, false
		}
		v := a.get(rd)
		v.Value = v.Value&0xffff | uint64(((w>>16)&15)<<12|w&0xfff)<<16
		a.put(rd, v, true)
		return true, false
	}
	if w == 0xe320f000 { // NOP hint
		return true, false
	}
	if w&0x0c000000 == 0 { // supported data processing instructions
		opcode := (w >> 21) & 15
		immediate := w&(1<<25) != 0
		var operand Constant
		if immediate {
			operand = Constant{uint64(bits.RotateLeft32(w&255, -2*int((w>>8)&15))), true}
		} else if w&0xff0 == 0 { // unshifted register
			operand = a.get(rm)
		} else {
			return false, false
		}
		if opcode >= 8 && opcode <= 11 && w&(1<<20) != 0 { // TST/TEQ/CMP/CMN
			return true, false
		}
		if rd == 15 { // any data-processing PC write is a flow barrier
			a.clear()
			return true, true
		}
		switch opcode {
		case 13: // MOV
			a.put(rd, operand, true)
		case 15: // MVN
			operand.Value = ^operand.Value
			a.put(rd, operand, true)
		case 2, 4: // SUB / ADD
			v := a.get(rn)
			v.Known = v.Known && operand.Known
			if opcode == 2 {
				v.Value -= operand.Value
			} else {
				v.Value += operand.Value
			}
			a.put(rd, v, true)
		default:
			return false, false
		}
		return true, false
	}
	if w&0x0c000000 == 0x04000000 { // LDR/STR, values in memory are unknown
		if w&(1<<25) != 0 && w&(1<<4) != 0 { // media instructions share this major class
			return false, false
		}
		if w&(1<<20) != 0 {
			if rd == 15 {
				a.clear()
				return true, true
			}
			a.put(rd, Constant{}, true)
		}
		if w&(1<<24) == 0 || w&(1<<21) != 0 { // writeback, including post-index
			if rn == 15 {
				return false, false
			}
			a.put(rn, Constant{}, true)
		}
		return true, false
	}
	if w&0x0e000000 == 0x08000000 { // LDM/STM
		if w&(1<<20) != 0 {
			if w&(1<<15) != 0 {
				a.clear()
				return true, true
			}
			for r := uint32(0); r < 15; r++ {
				if w&(1<<r) != 0 {
					a.put(r, Constant{}, true)
				}
			}
		}
		if w&(1<<21) != 0 {
			a.put(rn, Constant{}, true)
		}
		return true, false
	}
	return false, false
}
