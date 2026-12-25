package apkloader

import (
	"context"
	"testing"
)

// A byte-at-a-time decoder commonly asks for the unchanged input's length on
// each iteration. The instruction must not rescan that entire input each time.
func BenchmarkDalvikRepeatedArrayLength(b *testing.B) {
	e := &dalvikExecution{ctx: context.Background(), config: DefaultDalvikEmulatorConfig(), registers: make([]emuValue, 2)}
	e.registers[0] = emuValue{kind: emuArrayValue, array: &emuArray{typeName: "[B", elements: make([]emuValue, 16384)}}
	insn := MIRInsn{Kind: MIR_ARRAY_LENGTH, Dst: 1, Src1: 0}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, done := e.step(0, insn); done || e.registers[1].i != 16384 {
			b.Fatal("array length changed")
		}
	}
}

func TestDalvikArrayLengthProvenanceFollowsWritesAndAliases(t *testing.T) {
	e := &dalvikExecution{ctx: context.Background(), config: DefaultDalvikEmulatorConfig(), registers: make([]emuValue, 5)}
	array := &emuArray{typeName: "[B", elements: []emuValue{intValue(0, false, "", false), intValue(0, false, "", false)}}
	e.registers[0] = emuValue{kind: emuArrayValue, array: array}
	e.registers[1] = e.registers[0]
	e.registers[2] = intValue(1, false, "", false)
	e.registers[3] = intValue(7, false, "", false)
	length := MIRInsn{Kind: MIR_ARRAY_LENGTH, Dst: 4, Src1: 0}
	for i := 0; i < 3; i++ {
		if _, done := e.step(0, length); done || e.registers[4].transformed || e.registers[4].i != 2 {
			t.Fatal("unchanged array length lost its provenance")
		}
	}
	if _, done := e.step(0, MIRInsn{Kind: MIR_ARRAY_PUT, Src1: 1, Src2: 2, Src3: 3}); done {
		t.Fatal("aliased write failed")
	}
	if _, done := e.step(0, length); done || !e.registers[4].transformed || e.registers[4].i != 2 {
		t.Fatal("write through an alias left stale array-length provenance")
	}
	// A concrete arraycopy can remove every transformed element as well.
	plain := emuValue{kind: emuArrayValue, array: &emuArray{typeName: "[B", elements: []emuValue{intValue(8, false, "", false), intValue(9, false, "", false)}}}
	args := []emuValue{plain, intValue(0, false, "", false), e.registers[1], intValue(0, false, "", false), intValue(2, false, "", false)}
	if _, _, ok := e.summarizeCall("Ljava/lang/System;->arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)V", args); !ok {
		t.Fatal("arraycopy failed")
	}
	if _, done := e.step(0, length); done || e.registers[4].transformed {
		t.Fatal("arraycopy left stale transformed-element provenance")
	}
	if array.elements[0].i != 8 || array.elements[1].i != 9 {
		t.Fatal("array contents changed")
	}
}

func TestDalvikArrayLengthProvenanceFollowsFillAndDetachedClone(t *testing.T) {
	array := &emuArray{typeName: "[B", elements: []emuValue{intValue(0, false, "", false), intValue(0, false, "", false), intValue(0, false, "", false)}}
	if arrayTransformed(array) {
		t.Fatal("new input unexpectedly transformed")
	}
	e := &dalvikExecution{ctx: context.Background(), config: DefaultDalvikEmulatorConfig(), registers: []emuValue{{kind: emuArrayValue, array: array}}, method: OwnedDEXMethod{
		CodeUnits: []uint16{0x0026, 0x0003, 0x0000, 0x0000, 0x0300, 0x0001, 0x0003, 0x0000, 0x4241, 0x0043},
	}}
	if _, done := e.step(0, MIRInsn{Kind: MIR_FILL_ARRAY, Src1: 0, Offset: 0, Imm: 4}); done || !arrayTransformed(array) {
		t.Fatal("fill-array-data left stale untransformed provenance")
	}
	for i, want := range []int64{65, 66, 67} {
		if array.elements[i].i != want {
			t.Fatal("fill-array-data changed the concrete bytes")
		}
	}
	cloned := cloneEmuValue(e.registers[0])
	if cloned.array == array || !arrayTransformed(cloned.array) {
		t.Fatal("clone did not retain detached element provenance")
	}
	plain := cryptoTestBytes([]byte{1, 2, 3})
	args := []emuValue{plain, intValue(0, false, "", false), cloned, intValue(0, false, "", false), intValue(3, false, "", false)}
	if _, _, ok := e.summarizeCall("Ljava/lang/System;->arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)V", args); !ok {
		t.Fatal("clone arraycopy failed")
	}
	if arrayTransformed(cloned.array) || !arrayTransformed(array) || array.elements[0].i != 65 {
		t.Fatal("clone mutation changed source provenance or kept stale cached state")
	}
}
