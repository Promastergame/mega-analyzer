package apkloader

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

func (pg *PseudocodeGenerator) resolveMethod(refIdx uint32) *Method {
	if pg.dex == nil {
		return nil
	}
	return pg.dex.GetMethodByID(refIdx)
}

// Full argument list for /range, including calls with more than five register
// words. MIR-only callers have just the inline operands.
func (pg *PseudocodeGenerator) javaArgs(insn *MIRInsn) []uint16 {
	if args, ok := pg.invokeArgs[insn.Offset]; ok {
		return args
	}
	return insn.ArgsData[:min(int(insn.ArgsLen), len(insn.ArgsData))]
}

// Dalvik registers are unsigned 16-bit while MIR operands are int16, so above
// 32767 only the raw number is certain.
func (pg *PseudocodeGenerator) registerName(reg uint16) string {
	if reg > 32767 {
		return fmt.Sprintf("v%d", reg)
	}
	return pg.getVariableName(int16(reg))
}

// Dalvik counts words, Java counts arguments. Only discard a high word if
// the entire prototype matches; damaged references must not hide operands.
func javaArgumentRegisters(words []uint16, params []string) []uint16 {
	if len(words) == len(params) || len(params) > len(words) {
		return words
	}
	args := make([]uint16, 0, len(params))
	pos := 0
	for _, desc := range params {
		width := descriptorWordWidth(desc)
		if pos+width > len(words) || (width == 2 && words[pos+1] != words[pos]+1) {
			return words
		}
		args = append(args, words[pos])
		pos += width
	}
	if pos != len(words) {
		return words
	}
	return args
}

// javaCallShape returns the registers shown as call arguments, the descriptor
// each one is used as ("" when unknown) and whether a receiver precedes them.
func (pg *PseudocodeGenerator) javaCallShape(insn *MIRInsn) (args []uint16, types []string, receiver bool) {
	words := pg.javaArgs(insn)
	if insn.Kind == MIR_NEW_ARRAY {
		if pg.dex != nil {
			if desc := pg.dex.GetTypeByIndex(insn.RefIdx); len(desc) > 1 && desc[0] == '[' {
				return words, javaRepeat(desc[1:], len(words)), false
			}
		}
		return words, nil, false
	}
	m := pg.resolveMethod(insn.RefIdx)
	if m == nil || m.MethodName == "" || m.ClassName == "" {
		return words, nil, false
	}
	receiver = insn.InvokeKind != InvokeStatic && len(words) > 0
	if receiver {
		words = words[1:]
	}
	if args = javaArgumentRegisters(words, m.Parameters); len(args) == len(m.Parameters) {
		types = m.Parameters
	}
	return args, types, receiver
}

func javaRepeat(desc string, n int) []string {
	types := make([]string, n)
	for i := range types {
		types[i] = desc
	}
	return types
}

func (pg *PseudocodeGenerator) formatInvokeCall(insn *MIRInsn, inputs map[uint16]string, allocation *MIRInsn) string {
	operand := func(reg uint16) string {
		if expr, ok := inputs[reg]; ok {
			return expr
		}
		return pg.registerName(reg)
	}
	words := pg.javaArgs(insn)
	args, _, _ := pg.javaCallShape(insn)
	parts := make([]string, len(args))
	for i, reg := range args {
		parts[i] = operand(reg)
	}
	if insn.Kind == MIR_NEW_ARRAY {
		// filled-new-array names the array type; the literal prints its element type.
		return "new " + strings.TrimSuffix(pg.formatClassName(insn.RefIdx), "[]") + "[]{" + strings.Join(parts, ", ") + "}"
	}
	name := fmt.Sprintf("method_%d", insn.RefIdx)
	if m := pg.resolveMethod(insn.RefIdx); m != nil && m.MethodName != "" && m.ClassName != "" {
		name = m.MethodName
		switch {
		case insn.InvokeKind == InvokeStatic:
			name = javaType(m.ClassName) + "." + name
		case len(words) == 0:
			name = "/* missing receiver */ " + name
		default:
			receiver := operand(words[0])
			sig := pg.MethodSignature
			isThis := sig != nil && sig.IsConstructor && int16(words[0]) == pg.thisReg
			switch {
			case allocation != nil:
				name = receiver + " = new " + javaType(m.ClassName)
			case name == "<init>" && isThis:
				name = "super"
				if m.ClassName == sig.ClassName {
					name = "this"
				}
			case insn.InvokeKind == InvokeSuper:
				name = "super." + name
			default:
				// A constructor on any other register keeps its Dalvik form:
				// the allocation was rendered elsewhere or is not visible.
				name = receiver + "." + name
			}
		}
	}
	return name + "(" + strings.Join(parts, ", ") + ")"
}

// constructorReceiver reports the register a constructor call initializes.
func (pg *PseudocodeGenerator) constructorReceiver(insn *MIRInsn) (int16, bool) {
	if insn.Kind != MIR_INVOKE || insn.InvokeKind != InvokeDirect {
		return 0, false
	}
	method := pg.resolveMethod(insn.RefIdx)
	args := pg.javaArgs(insn)
	if method == nil || method.MethodName != "<init>" || len(args) == 0 {
		return 0, false
	}
	return int16(args[0]), true
}

// javaFusedAllocations marks the new-instance instructions of a block that
// fuse with their invoke-direct <init>. Only pairs inside one block fuse, so
// an allocation is never dropped while waiting for a constructor elsewhere.
func (pg *PseudocodeGenerator) javaFusedAllocations(block *BasicBlock) map[int]bool {
	var fused map[int]bool
	pending := make(map[int16]int)
	for i := range block.Insns {
		insn := &block.Insns[i]
		switch {
		case insn.Kind == MIR_UNKNOWN:
			return nil
		case insn.Kind == MIR_NEW_INSTANCE:
			pending[insn.Dst] = i
			continue
		case insn.Dst >= 0 && insn.Kind != MIR_CHECK_CAST:
			delete(pending, insn.Dst)
		}
		if reg, ok := pg.constructorReceiver(insn); ok {
			if _, yes := pending[reg]; yes {
				if fused == nil {
					fused = make(map[int]bool)
				}
				fused[pending[reg]] = true
			}
			delete(pending, reg)
		}
	}
	return fused
}

// Count reads per definition, not per register. Two also means "may escape".
// No substitution through branches, unknown opcodes, or exception handlers.
type javaUses []uint8

func (u javaUses) single(i int) bool { return u != nil && u[i] == 1 }

// Dalvik constants are untyped words: the kinds their registers are read as
// decide whether 1098907648 is shown as an int or as 16.0f.
const (
	javaAsFloat = 1 << iota
	javaAsDouble
	javaAsRef
	javaAsBool
	javaAsInt
)

func javaDescriptorKind(desc string) uint8 {
	switch desc {
	case "F":
		return javaAsFloat
	case "D":
		return javaAsDouble
	case "Z":
		return javaAsBool
	case "I", "J", "B", "S", "C":
		return javaAsInt
	case "", "V":
		return 0
	}
	return javaAsRef
}

// javaTypeNameKind classifies a Java type name the way javaDescriptorKind
// classifies a descriptor.
func javaTypeNameKind(name string) uint8 {
	switch name {
	case "float":
		return javaAsFloat
	case "double":
		return javaAsDouble
	case "boolean":
		return javaAsBool
	case "int", "long", "short", "byte", "char":
		return javaAsInt
	}
	if name == "" || name == "void" {
		return 0
	}
	return javaAsRef
}

func javaDataKind(t MIRDataType) uint8 {
	switch t {
	case TypeFloat:
		return javaAsFloat
	case TypeDouble:
		return javaAsDouble
	case TypeBoolean:
		return javaAsBool
	case TypeObject:
		return javaAsRef
	case TypeInt, TypeLong, TypeShort, TypeByte, TypeChar:
		return javaAsInt
	}
	return 0
}

// javaUseCounts also returns, per instruction, the kinds its destination is
// read as; literals use that to pick a Java type.
func (pg *PseudocodeGenerator) javaUseCounts(block *BasicBlock) (javaUses, []uint8) {
	if pg.dex == nil || len(pg.CFG.ExceptionEdges) != 0 {
		return nil, nil
	}
	uses := make(javaUses, len(block.Insns))
	kinds := make([]uint8, len(block.Insns))
	defs := make(map[int16]int)
	read := func(reg int16, kind uint8) {
		i, ok := defs[reg]
		if !ok {
			return
		}
		kinds[i] |= kind
		if uses[i] < 2 {
			uses[i]++
		}
	}
	for i := range block.Insns {
		insn := &block.Insns[i]
		if insn.Kind == MIR_UNKNOWN {
			return nil, nil
		}
		var operands [3]uint8
		switch insn.Kind {
		case MIR_ADD, MIR_SUB, MIR_RSUB, MIR_MUL, MIR_DIV, MIR_REM,
			MIR_AND, MIR_OR, MIR_XOR, MIR_SHL, MIR_SHR, MIR_USHR,
			MIR_NEG, MIR_NOT, MIR_CMP, MIR_CMPL, MIR_CMPG:
			operands[0], operands[1] = javaDataKind(insn.DataType), javaDataKind(insn.DataType)
		case MIR_CONVERT:
			operands[0] = javaTypeNameKind(pg.conversions[insn.Offset].From)
		case MIR_FIELD_PUT:
			if field := pg.dex.GetFieldByID(insn.RefIdx); field != nil {
				operands[0] = javaDescriptorKind(field.TypeName)
			}
			operands[1] = javaAsRef
		case MIR_RETURN:
			if pg.MethodSignature != nil {
				operands[0] = javaTypeNameKind(pg.MethodSignature.ReturnType.BaseType)
			}
		case MIR_THROW, MIR_MONITOR_ENTER, MIR_MONITOR_EXIT, MIR_CHECK_CAST, MIR_INSTANCE_OF, MIR_ARRAY_LENGTH, MIR_ARRAY_GET:
			operands[0] = javaAsRef
		}
		switch insn.Kind {
		case MIR_ARRAY_GET, MIR_NEW_ARRAY:
			operands[1] = javaAsInt
		case MIR_ARRAY_PUT:
			operands[0], operands[1] = javaAsRef, javaAsInt
		}
		read(insn.Src1, operands[0])
		read(insn.Src2, operands[1])
		read(insn.Src3, operands[2])
		if insn.Kind == MIR_INVOKE || insn.Kind == MIR_NEW_ARRAY {
			args, types, receiver := pg.javaCallShape(insn)
			if receiver {
				read(int16(pg.javaArgs(insn)[0]), javaAsRef)
			}
			for j, reg := range args {
				var kind uint8
				if j < len(types) {
					kind = javaDescriptorKind(types[j])
				}
				read(int16(reg), kind)
			}
		}
		if insn.Dst >= 0 && insn.Kind != MIR_CHECK_CAST {
			defs[insn.Dst] = i
		}
	}
	if len(block.Succs) != 0 {
		for _, i := range defs {
			uses[i] = 2
		}
	}
	return uses, kinds
}

// Only fold into a nearby call. Never sink an expression past another call,
// field access, branch, or a write to a register a folded expression names.
func (pg *PseudocodeGenerator) nextCallUses(insns []MIRInsn, i int, uses javaUses, pending map[uint16]bool) bool {
	reg := uint16(insns[i].Dst)
	for j := i + 1; j < len(insns) && j <= i+8; j++ {
		next := &insns[j]
		if next.Kind == MIR_CONST && next.ConstKind != ConstClass && uses.single(j) && next.Dst != int16(reg) {
			continue
		}
		if next.Kind != MIR_INVOKE && !(next.Kind == MIR_NEW_ARRAY && next.Dst < 0) {
			return false
		}
		args := pg.javaArgs(next)
		if !slices.Contains(args, reg) {
			return false
		}
		// A literal in between that rewrites a register named by a pending
		// expression must be inlined into this call, not shown above it.
		for k := i + 1; k < j; k++ {
			if pending[uint16(insns[k].Dst)] && !slices.Contains(args, uint16(insns[k].Dst)) {
				return false
			}
		}
		return true
	}
	return false
}

// javaCatchHeader names what a handler block catches. DEX lists a catch-all
// as Throwable plus a marker; both together simply mean "catch-all".
func javaCatchHeader(types []string) string {
	catchAll := slices.Contains(types, "")
	var names []string
	for _, desc := range types {
		if desc == "" || (catchAll && desc == "Ljava/lang/Throwable;") {
			continue
		}
		if name := javaType(desc); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if catchAll {
		names = append(names, "catch-all")
	}
	if len(names) == 0 {
		return "catch /* missing type */"
	}
	return "catch " + strings.Join(names, " | ")
}

// javaCast is the source and target Java type of a Dalvik conversion.
type javaCast struct{ From, To string }

// Indexed by opcode - 0x81: int-to-long, int-to-float, ... int-to-short.
var javaConversions = [...]javaCast{
	{"int", "long"}, {"int", "float"}, {"int", "double"},
	{"long", "int"}, {"long", "float"}, {"long", "double"},
	{"float", "int"}, {"float", "long"}, {"float", "double"},
	{"double", "int"}, {"double", "long"}, {"double", "float"},
	{"int", "byte"}, {"int", "char"}, {"int", "short"},
}

func javaConversion(op uint8) (javaCast, bool) {
	if op-0x81 >= uint8(len(javaConversions)) {
		return javaCast{}, false
	}
	c := javaConversions[op-0x81]
	return c, c.To != ""
}

// javaPlainFloat keeps a decimal point so "16" does not read as an int.
func javaPlainFloat(text string) string {
	if strings.ContainsAny(text, ".eE") {
		return text
	}
	return text + ".0"
}

func javaFloatLiteral(f float32) string {
	switch {
	case math.IsNaN(float64(f)):
		return "Float.NaN"
	case math.IsInf(float64(f), 1):
		return "Float.POSITIVE_INFINITY"
	case math.IsInf(float64(f), -1):
		return "Float.NEGATIVE_INFINITY"
	}
	return javaPlainFloat(strconv.FormatFloat(float64(f), 'g', -1, 32)) + "f"
}

func javaDoubleLiteral(d float64) string {
	switch {
	case math.IsNaN(d):
		return "Double.NaN"
	case math.IsInf(d, 1):
		return "Double.POSITIVE_INFINITY"
	case math.IsInf(d, -1):
		return "Double.NEGATIVE_INFINITY"
	}
	return javaPlainFloat(strconv.FormatFloat(d, 'g', -1, 64)) + "d"
}
