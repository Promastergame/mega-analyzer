package apkloader

import (
	"reflect"
)

// The native loop is enabled by an instruction/dataflow proof, never by a
// class/method name or by comparing a few output bytes. A recorded normal path
// is accepted only when every dispatcher decision is constant throughout the
// remaining range, except for the proven loop bound. The final byte and exit
// path are interpreted normally.
type dalvikXORLoop struct {
	header                    int
	input, key, output, index int16
	trace                     []int
	seed                      []emuValue
	attempts                  int
	ready, rejected           bool
	readBeforeWrite           []bool
	invariants                []emuValue
	provedInput, provedKey    *emuArray
	provedOutput              *emuArray
	minIndex                  int
	steps                     int
}

func findDalvikXORLoop(e *dalvikExecution) *dalvikXORLoop {
	for pc := 0; pc+7 <= len(e.mir); pc++ {
		x := e.mir[pc : pc+7]
		if x[0].Kind != MIR_ARRAY_GET || x[0].DataType != TypeByte || x[1].Kind != MIR_ARRAY_LENGTH || x[2].Kind != MIR_REM || x[2].DataType != TypeInt || x[3].Kind != MIR_ARRAY_GET || x[3].DataType != TypeByte || x[4].Kind != MIR_XOR || x[4].DataType != TypeInt || x[5].Kind != MIR_CONVERT || pc+5 >= len(e.method.RawInsns) || e.method.RawInsns[pc+5].Op != 0x8d || x[6].Kind != MIR_ARRAY_PUT || x[6].DataType != TypeByte {
			continue
		}
		a, b, i := x[0].Dst, x[1].Dst, x[0].Src2
		if x[2].Dst != b || x[2].Src1 != i || x[2].Src2 != b || x[3].Dst != b || x[3].Src1 != x[1].Src1 || x[3].Src2 != b || x[4].Dst != a || x[4].Src1 != a || x[4].Src2 != b || x[5].Dst != a || x[5].Src1 != a || x[6].Src3 != a || x[6].Src2 != i {
			continue
		}
		regs := []int16{a, b, i, x[0].Src1, x[1].Src1, x[6].Src1}
		unique := make(map[int16]bool)
		for _, r := range regs {
			if r < 0 || int(r) >= len(e.registers) || unique[r] {
				unique = nil
				break
			}
			unique[r] = true
		}
		if unique != nil {
			return &dalvikXORLoop{header: pc, input: x[0].Src1, key: x[1].Src1, output: x[6].Src1, index: i}
		}
	}
	return nil
}

func (loop *dalvikXORLoop) observe(e *dalvikExecution, pc int) {
	if loop.rejected {
		return
	}
	if pc == loop.header {
		if loop.ready {
			loop.accelerate(e)
			return
		}
		if len(loop.trace) > 0 && loop.prove(e) {
			loop.ready = true
			loop.accelerate(e)
			return
		}
		loop.attempts++
		if loop.attempts > 3 {
			loop.rejected = true
			return
		}
		loop.trace = nil
		loop.seed = append([]emuValue(nil), e.registers...)
	}
	if loop.seed != nil {
		if len(loop.trace) >= 512 {
			loop.rejected = true
			loop.seed = nil
			loop.trace = nil
			return
		}
		loop.trace = append(loop.trace, pc)
	}
}

type xorSymbolKind uint8

const (
	xorConcrete xorSymbolKind = iota
	xorIndex
	xorRemainder
	xorInputByte
	xorKeyByte
	xorByte
)

type xorSymbol struct {
	kind   xorSymbolKind
	value  emuValue
	delta  int64
	narrow bool
}

func sameXORScalar(a, b emuValue) bool {
	return a.kind == b.kind && a.i == b.i && a.s == b.s && a.transformed == b.transformed && a.wideHigh == b.wideHigh && a.staticOrigin == b.staticOrigin && reflect.DeepEqual(a.ops, b.ops)
}

func (loop *dalvikXORLoop) arrays(e *dalvikExecution) (*emuArray, *emuArray, *emuArray, int, bool) {
	in, iok := e.array(loop.input)
	key, kok := e.array(loop.key)
	out, ook := e.array(loop.output)
	i, known := e.integral(loop.index)
	if !iok || !kok || !ook || !known || in == key || in == out || key == out || in.typeName != "[B" || key.typeName != "[B" || out.typeName != "[B" || len(in.elements) != len(out.elements) || len(key.elements) == 0 || i < 0 || i >= int64(len(in.elements)) || e.registers[loop.output].staticOrigin != "" || e.allowStaticWrites {
		return nil, nil, nil, 0, false
	}
	return in, key, out, int(i), true
}

func (loop *dalvikXORLoop) prove(e *dalvikExecution) bool {
	in, key, out, index, ok := loop.arrays(e)
	if !ok || len(loop.seed) != len(e.registers) || len(loop.trace) < 7 || index >= len(in.elements)-1 {
		return false
	}
	seedIndex := loop.seed[loop.index]
	if !isIntegral(seedIndex) || seedIndex.i+1 != int64(index) || loop.seed[loop.input].array != in || loop.seed[loop.key].array != key || loop.seed[loop.output].array != out {
		return false
	}
	symbols := make([]xorSymbol, len(loop.seed))
	for r, v := range loop.seed {
		symbols[r] = xorSymbol{value: v}
	}
	symbols[loop.index].kind = xorIndex
	written := make([]bool, len(symbols))
	reads := make([]bool, len(symbols))
	read := func(r int16) (xorSymbol, bool) {
		if r < 0 || int(r) >= len(symbols) {
			return xorSymbol{}, false
		}
		if !written[r] {
			reads[r] = true
		}
		return symbols[r], true
	}
	write := func(r int16, v xorSymbol) bool {
		if r < 0 || int(r) >= len(symbols) {
			return false
		}
		symbols[r] = v
		written[r] = true
		return true
	}
	var pending xorSymbol
	stores := 0
	for pos, pc := range loop.trace {
		m := e.mir[pc]
		next := pc + 1
		switch m.Kind {
		case MIR_NOP:
		case MIR_CONST:
			var v emuValue
			if m.ConstKind == ConstString {
				s, found := e.method.References.Strings[m.RefIdx]
				if !found {
					return false
				}
				v = stringValue(s, "const-string", false)
			} else if m.ConstKind == ConstLit && m.DataType != TypeLong {
				v = intValue(m.Imm, false, "const", false)
			} else {
				return false
			}
			if !write(m.Dst, xorSymbol{value: v}) {
				return false
			}
		case MIR_MOVE:
			v, found := read(m.Src1)
			if !found || !write(m.Dst, v) {
				return false
			}
		case MIR_ARRAY_LENGTH:
			v, found := read(m.Src1)
			if !found || v.kind != xorConcrete || v.value.kind != emuArrayValue || v.value.array == nil || v.value.array == out {
				return false
			}
			if !write(m.Dst, xorSymbol{value: intValue(int64(len(v.value.array.elements)), false, "array-length", arrayTransformed(v.value.array))}) {
				return false
			}
		case MIR_ARRAY_GET:
			a, af := read(m.Src1)
			i, ifound := read(m.Src2)
			if !af || !ifound || a.kind != xorConcrete {
				return false
			}
			kind := xorInputByte
			if a.value.array == in && i.kind == xorIndex && i.delta == 0 {
			} else if a.value.array == key && i.kind == xorRemainder && i.delta == 0 {
				kind = xorKeyByte
			} else {
				return false
			}
			if !write(m.Dst, xorSymbol{kind: kind}) {
				return false
			}
		case MIR_ADD, MIR_REM, MIR_XOR:
			a, af := read(m.Src1)
			b := xorSymbol{value: intValue(m.Imm, false, "", false)}
			bf := true
			if m.Src2 >= 0 {
				b, bf = read(m.Src2)
			}
			if !af || !bf || m.DataType != TypeInt {
				return false
			}
			v := xorSymbol{}
			if a.kind == xorConcrete && b.kind == xorConcrete && isIntegral(a.value) && isIntegral(b.value) {
				n, valid := evalMIRBinary(m.Kind, TypeInt, a.value.i, b.value.i)
				if !valid {
					return false
				}
				v.value = intValue(n, false, mirOpName(m.Kind), true)
				v.value.ops = append(combineOps(a.value, b.value), mirOpName(m.Kind))
			} else if m.Kind == MIR_ADD && a.kind == xorIndex && b.kind == xorConcrete && isIntegral(b.value) && b.value.i == 1 {
				v = a
				v.delta++
				v.value = intValue(0, false, mirOpName(m.Kind), true)
				v.value.ops = append(combineOps(a.value, b.value), mirOpName(m.Kind))
			} else if m.Kind == MIR_REM && a.kind == xorIndex && a.delta == 0 && b.kind == xorConcrete && isIntegral(b.value) && b.value.i == int64(len(key.elements)) {
				v = xorSymbol{kind: xorRemainder}
			} else if m.Kind == MIR_XOR && (a.kind == xorInputByte && b.kind == xorKeyByte || a.kind == xorKeyByte && b.kind == xorInputByte) {
				v = xorSymbol{kind: xorByte}
			} else {
				return false
			}
			if !write(m.Dst, v) {
				return false
			}
		case MIR_CONVERT:
			v, found := read(m.Src1)
			if !found || v.kind != xorByte || pc >= len(e.method.RawInsns) || e.method.RawInsns[pc].Op != 0x8d {
				return false
			}
			v.narrow = true
			v.value = intValue(0, false, "convert", true)
			if !write(m.Dst, v) {
				return false
			}
		case MIR_ARRAY_PUT:
			a, af := read(m.Src1)
			i, ifound := read(m.Src2)
			v, vf := read(m.Src3)
			if !af || !ifound || !vf || a.kind != xorConcrete || a.value.array != out || i.kind != xorIndex || i.delta != 0 || v.kind != xorByte || !v.narrow || stores != 0 {
				return false
			}
			stores++
		case MIR_INVOKE:
			ref, found := e.method.References.Methods[m.RefIdx]
			args := m.Args()
			if !found || ref.Descriptor() != "Ljava/lang/String;->hashCode()I" || len(args) != 1 {
				return false
			}
			v, found := read(int16(args[0]))
			if !found || v.kind != xorConcrete || v.value.kind != emuString {
				return false
			}
			value, _, supported := e.summarizeCryptoCall(ref.Descriptor(), []emuValue{v.value})
			if !supported {
				return false
			}
			pending = xorSymbol{value: value}
		case MIR_MOVE_RESULT:
			if pending.value.kind == emuUnknown || !write(m.Dst, pending) {
				return false
			}
			pending = xorSymbol{}
		case MIR_IF:
			a, af := read(m.Src1)
			b := xorSymbol{value: intValue(0, false, "", false)}
			bf := true
			if m.Src2 >= 0 {
				b, bf = read(m.Src2)
			}
			if !af || !bf {
				return false
			}
			at := func(v xorSymbol, i int64) (int64, bool) {
				if v.kind == xorConcrete && isIntegral(v.value) {
					return v.value.i, true
				}
				if v.kind == xorIndex {
					return i + v.delta, true
				}
				return 0, false
			}
			a0, aok := at(a, int64(index))
			b0, bok := at(b, int64(index))
			a1, aok1 := at(a, int64(len(in.elements)-2))
			b1, bok1 := at(b, int64(len(in.elements)-2))
			if !aok || !bok || !aok1 || !bok1 || evalMIRCondition(m.Cond, a0, b0) != evalMIRCondition(m.Cond, a1, b1) {
				return false
			}
			// Equality can be false at both endpoints and true in between.
			if m.Cond == CondEQ || m.Cond == CondNE || m.Cond == CondEQZ || m.Cond == CondNEZ {
				d0, d1 := a0-b0, a1-b1
				if (d0 != 0 || d1 != 0) && (d0 <= 0 && d1 >= 0 || d1 <= 0 && d0 >= 0) {
					return false
				}
			}
			if evalMIRCondition(m.Cond, a0, b0) {
				var found bool
				next, found = e.offsets[uint32(int64(m.Offset)+m.Imm)]
				if !found {
					return false
				}
			}
		case MIR_GOTO:
			var found bool
			next, found = e.offsets[uint32(int64(m.Offset)+m.Imm)]
			if !found {
				return false
			}
		case MIR_SWITCH:
			v, found := read(m.Src1)
			if !found || v.kind != xorConcrete || !isIntegral(v.value) {
				return false
			}
			target, taken, err := decodeOwnedSwitchTarget(e.method.CodeUnits, m.Offset, m.Imm, int32(v.value.i), e.config.MaxSwitchEntries)
			if err != nil {
				return false
			}
			if taken {
				next, found = e.offsets[uint32(target)]
				if !found {
					return false
				}
			}
		default:
			return false
		}
		want := loop.header
		if pos+1 < len(loop.trace) {
			want = loop.trace[pos+1]
		}
		if next != want {
			return false
		}
	}
	if stores != 1 || symbols[loop.index].kind != xorIndex || symbols[loop.index].delta != 1 || !sameXORScalar(symbols[loop.index].value, emuValue{kind: seedIndex.kind, i: 0, transformed: seedIndex.transformed, ops: seedIndex.ops, staticOrigin: seedIndex.staticOrigin, wideHigh: seedIndex.wideHigh}) {
		return false
	}
	for r, readFirst := range reads {
		if !readFirst || int16(r) == loop.index || int16(r) == loop.output {
			continue
		}
		v := symbols[r]
		if v.kind != xorConcrete {
			return false
		}
		if loop.seed[r].kind == emuArrayValue {
			if v.value.array != loop.seed[r].array {
				return false
			}
		} else if !sameXORScalar(v.value, loop.seed[r]) {
			return false
		}
	}
	loop.steps = len(loop.trace)
	loop.readBeforeWrite = reads
	loop.invariants = append([]emuValue(nil), e.registers...)
	for r := range loop.invariants {
		loop.invariants[r].ops = append([]string(nil), e.registers[r].ops...)
	}
	loop.provedInput, loop.provedKey, loop.provedOutput = in, key, out
	loop.minIndex = index
	loop.seed = nil
	return true
}

// A method may leave this cycle and later reenter its header with a different
// dispatcher state, index range or arrays. The original proof covers only its
// recorded invariants and range; any change permanently disables this plan.
func (loop *dalvikXORLoop) invariantsHold(e *dalvikExecution, in, key, out *emuArray, index int) bool {
	if in != loop.provedInput || key != loop.provedKey || out != loop.provedOutput || index < loop.minIndex || len(loop.invariants) != len(e.registers) {
		return false
	}
	for r, readFirst := range loop.readBeforeWrite {
		if !readFirst || int16(r) == loop.index || int16(r) == loop.output {
			continue
		}
		previous, current := loop.invariants[r], e.registers[r]
		if previous.array != current.array || previous.object != current.object || !sameXORScalar(previous, current) {
			return false
		}
	}
	return true
}

func (loop *dalvikXORLoop) accelerate(e *dalvikExecution) {
	in, key, out, index, ok := loop.arrays(e)
	if !ok || !loop.invariantsHold(e, in, key, out, index) {
		loop.rejected = true
		return
	}
	if len(e.result.Trace) < e.config.MaxTraceEntries {
		return
	}
	count := len(in.elements) - 1 - index
	if remaining := e.config.MaxSteps - e.result.Steps; count > remaining {
		count = remaining
	}
	if count < 2 {
		return
	}
	// Validate every byte read by the native path before mutating its output.
	for _, a := range []*emuArray{in, key} {
		for i, v := range a.elements {
			if i&1023 == 0 && e.ctx.Err() != nil {
				return
			}
			if !isIntegral(v) || v.i < -128 || v.i > 127 {
				return
			}
		}
	}
	// Leave one ordinary iteration after the skipped range. Its proven
	// write-before-read discipline restores exact scratch-register state.
	count--
	output := e.registers[loop.output]
	for n := 0; n < count; n++ {
		if n&63 == 0 && e.ctx.Err() != nil {
			count = n
			break
		}
		i := index + n
		v := intValue(int64(int8(in.elements[i].i^key.elements[i%len(key.elements)].i)), false, "convert", true)
		v.ops = append(v.ops, "array-put")
		out.elements[i] = v
		output.ops = append(output.ops, "array-put")
	}
	if count == 0 {
		return
	}
	output.transformed = true
	out.transformedState = 2
	e.registers[loop.output] = output
	indexValue := e.registers[loop.index]
	indexValue.i += int64(count)
	e.registers[loop.index] = indexValue
	e.result.Steps += count
	e.result.NativeXORBytes += count
	e.result.ReplacedMIRSteps += count * loop.steps
	e.result.TraceTruncated = true
}
