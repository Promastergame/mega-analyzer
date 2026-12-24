package apkloader

// singletonAccessorShape recognizes the normal path of a synchronized lazy
// cache accessor. Only the receiver identity is summarized; the shared static
// snapshot is never modified. The actual constructor must still pass pure
// evaluation, and methods subsequently called on the token cannot read state.
func singletonAccessorShape(method OwnedDEXMethod, maxSwitchEntries int) (Method, bool) {
	if !method.IsStatic() || len(method.Parameters) != 0 || method.ReturnType != method.ClassName {
		return Method{}, false
	}
	insns := LowerToMIR(method.RawInsns)
	reachable, valid := normalPureReachability(method, insns, maxSwitchEntries)
	if !valid {
		return Method{}, false
	}
	var normal []MIRInsn
	for i, insn := range insns {
		if reachable[i] && insn.Kind != MIR_NOP {
			normal = append(normal, insn)
		}
	}
	if len(normal) != 11 {
		return Method{}, false
	}
	kinds := []MIROpKind{MIR_CONST, MIR_MONITOR_ENTER, MIR_FIELD_GET, MIR_IF, MIR_NEW_INSTANCE, MIR_INVOKE, MIR_FIELD_PUT, MIR_GOTO, MIR_FIELD_GET, MIR_MONITOR_EXIT, MIR_RETURN}
	for i, kind := range kinds {
		if normal[i].Kind != kind {
			return Method{}, false
		}
	}
	classReg, receiverReg := normal[0].Dst, normal[2].Dst
	if classReg < 0 || receiverReg < 0 || classReg == receiverReg || normal[0].ConstKind != ConstClass || method.References.Types[normal[0].RefIdx] != method.ClassName || normal[1].Src1 != classReg || normal[9].Src1 != classReg {
		return Method{}, false
	}
	field, ok := method.References.Fields[normal[2].RefIdx]
	if !ok || normal[2].FieldKind != FieldStatic || field.ClassName != method.ClassName || field.TypeName != method.ClassName {
		return Method{}, false
	}
	write, writeOK := method.References.Fields[normal[6].RefIdx]
	read, readOK := method.References.Fields[normal[8].RefIdx]
	if !writeOK || !readOK || write.Descriptor() != field.Descriptor() || read.Descriptor() != field.Descriptor() || normal[6].FieldKind != FieldStatic || normal[8].FieldKind != FieldStatic || normal[6].Src1 != receiverReg || normal[8].Dst != receiverReg || normal[10].Src1 != receiverReg {
		return Method{}, false
	}
	if normal[3].Src1 != receiverReg || normal[3].Src2 >= 0 || normal[3].Cond != CondNEZ || int64(normal[3].Offset)+normal[3].Imm != int64(normal[8].Offset) || int64(normal[7].Offset)+normal[7].Imm != int64(normal[8].Offset) {
		return Method{}, false
	}
	ctor, ok := method.References.Methods[normal[5].RefIdx]
	args := normal[5].Args()
	if explicit := method.InvokeArgs[normal[5].Offset]; len(explicit) > 0 {
		args = explicit
	}
	if !ok || normal[4].Dst != receiverReg || method.References.Types[normal[4].RefIdx] != method.ClassName || normal[5].InvokeKind != InvokeDirect || ctor.ClassName != method.ClassName || ctor.MethodName != "<init>" || len(ctor.Parameters) != 0 || ctor.ReturnType != "V" || len(args) != 1 || int16(args[0]) != receiverReg {
		return Method{}, false
	}
	return ctor, true
}

func (e *dalvikExecution) summarizeOwnedSingleton(method OwnedDEXMethod, offset uint32) (emuValue, bool) {
	ctor, matched := singletonAccessorShape(method, e.config.MaxSwitchEntries)
	if !matched || e.session == nil || e.session.resolver == nil {
		return emuValue{}, false
	}
	// A populated cache must agree with the exact receiver type. A declared
	// return type alone cannot replace a known different runtime object.
	for _, insn := range LowerToMIR(method.RawInsns) {
		if insn.Kind != MIR_FIELD_GET || insn.FieldKind != FieldStatic {
			continue
		}
		field := method.References.Fields[insn.RefIdx]
		if field.ClassName != method.ClassName || field.TypeName != method.ClassName {
			continue
		}
		if cached, exists := e.session.statics.Resolve(field.Descriptor()); exists && cached.Kind != StaticNull && (cached.Kind != StaticObject || cached.TypeName != method.ClassName) {
			return emuValue{}, false
		}
	}
	ownedCtor, found := e.session.resolver.Resolve(ctor.Descriptor())
	if !found || !e.methodEligibility(ownedCtor, false, make(map[string]struct{})).Eligible || !e.reserve(1, 64) {
		return emuValue{}, false
	}
	receiver := emuValue{kind: emuObject, object: &emuObjectValue{typeName: method.ClassName, owned: true}}
	_, _, ok := e.summarizeAppCall(ctor.Descriptor(), []emuValue{receiver}, offset)
	if !ok {
		return emuValue{}, false
	}
	receiver.object.initialized = true
	receiver.transformed = true
	receiver.ops = []string{"verified-stateless-singleton:" + method.Descriptor()}
	return receiver, true
}
