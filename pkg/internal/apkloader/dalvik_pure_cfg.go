package apkloader

// Eligibility follows every possible normal edge, including both sides of an
// unknown conditional. Exception handlers are entered only by exceptions, which
// this evaluator never catches: invalid calls, bounds or padding abort the fold.
// Unreachable catch logging therefore does not reject a valid normal path.
func normalPureReachability(method OwnedDEXMethod, insns []MIRInsn, maxSwitchEntries int) ([]bool, bool) {
	reachable := make([]bool, len(insns))
	if len(insns) == 0 {
		return reachable, false
	}
	offsets := make(map[uint32]int, len(insns))
	for i, insn := range insns {
		offsets[insn.Offset] = i
	}
	queue := []int{0}
	reachable[0] = true
	add := func(offset int64) bool {
		if offset < 0 || offset > int64(^uint32(0)) {
			return false
		}
		index, ok := offsets[uint32(offset)]
		if !ok || insns[index].Kind == MIR_PAYLOAD {
			return false
		}
		if !reachable[index] {
			reachable[index] = true
			queue = append(queue, index)
		}
		return true
	}
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		insn := insns[i]
		switch insn.Kind {
		case MIR_RETURN, MIR_THROW:
			continue
		case MIR_GOTO:
			if !add(int64(insn.Offset) + insn.Imm) {
				return reachable, false
			}
			continue
		case MIR_IF:
			if !add(int64(insn.Offset) + insn.Imm) {
				return reachable, false
			}
		case MIR_SWITCH:
			payload, err := relativePayloadOffset(method.CodeUnits, insn.Offset, insn.Imm)
			if err != nil || payload+2 > uint32(len(method.CodeUnits)) {
				return reachable, false
			}
			count := int(method.CodeUnits[payload+1])
			if count > maxSwitchEntries {
				return reachable, false
			}
			targetBase := int(payload) + 4
			switch method.CodeUnits[payload] {
			case 0x0100:
			case 0x0200:
				targetBase = int(payload) + 2 + count*2
			default:
				return reachable, false
			}
			if targetBase+count*2 > len(method.CodeUnits) {
				return reachable, false
			}
			for j := 0; j < count; j++ {
				position := targetBase + j*2
				delta := int32(uint32(method.CodeUnits[position]) | uint32(method.CodeUnits[position+1])<<16)
				if !add(int64(insn.Offset) + int64(delta)) {
					return reachable, false
				}
			}
		}
		if i+1 >= len(insns) || !add(int64(insns[i+1].Offset)) {
			return reachable, false
		}
	}
	return reachable, true
}
