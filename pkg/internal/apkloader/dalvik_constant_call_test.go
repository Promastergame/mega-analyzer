package apkloader

import (
	"context"
	"reflect"
	"testing"
)

func TestEvaluateOwnedStaticMethodConcreteReferenceNullGuard(t *testing.T) {
	method := ownedMethodForEmulator(2, []uint16{0x0139, 0x0004, 0x0012, 0x0011, 0x0111})
	method.Parameters = []string{"Ljava/lang/String;"}
	method.ReturnType = "Ljava/lang/String;"
	method.AccessFlags = accessFlagStatic
	method.InsSize = 1
	method.Code.InsSize = 1
	value, result, ok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, []OwnedStaticValue{{Kind: StaticString, TypeName: "Ljava/lang/String;", String: "known input"}}, DefaultDalvikEmulatorConfig())
	if !ok || result.Status != DalvikEmulationRecovered || value.String != "known input" {
		t.Fatalf("non-null argument rejected: %+v %+v", value, result)
	}
	config := DefaultDalvikEmulatorConfig()
	config.MaxStringBytes = 3
	if _, result, ok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, []OwnedStaticValue{{Kind: StaticString, String: "oversized"}}, config); ok || result.Status != DalvikEmulationBudgetExhausted {
		t.Fatalf("argument bound missing: %+v", result)
	}
}

func TestEvaluateOwnedStaticMethodCopiesByteArguments(t *testing.T) {
	method := ownedMethodForEmulator(3, []uint16{0x7012, 0x0112, 0x004f, 0x0102, 0x0211})
	method.Parameters = []string{"[B"}
	method.ReturnType = "[B"
	method.AccessFlags = accessFlagStatic
	method.InsSize = 1
	method.Code.InsSize = 1
	argument := OwnedStaticValue{Kind: StaticArray, TypeName: "[B", Elements: []OwnedStaticValue{{Kind: StaticIntegral, Int64: 1}, {Kind: StaticIntegral, Int64: 2}}}
	value, result, ok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, []OwnedStaticValue{argument}, DefaultDalvikEmulatorConfig())
	if !ok || value.Kind != StaticArray || len(value.Elements) != 2 || value.Elements[0].Int64 != 7 {
		t.Fatalf("array result missing: %+v %+v", value, result)
	}
	if argument.Elements[0].Int64 != 1 {
		t.Fatal("caller-owned argument was mutated")
	}
}

func TestDalvikPureArrayCopyOverlapAndBounds(t *testing.T) {
	array := &emuArray{typeName: "[B", elements: []emuValue{intValue(1, false, "", false), intValue(2, false, "", false), intValue(3, false, "", false)}}
	e := &dalvikExecution{config: DefaultDalvikEmulatorConfig()}
	args := []emuValue{{kind: emuArrayValue, array: array}, intValue(0, false, "", false), {kind: emuArrayValue, array: array}, intValue(1, false, "", false), intValue(2, false, "", false)}
	_, _, ok := e.summarizeCall("Ljava/lang/System;->arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)V", args)
	if !ok || array.elements[1].i != 1 || array.elements[2].i != 2 {
		t.Fatal("overlapping arraycopy is incorrect")
	}
	before := append([]emuValue(nil), array.elements...)
	args[4] = intValue(10, false, "", false)
	if _, _, ok = e.summarizeCall("Ljava/lang/System;->arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)V", args); ok || !reflect.DeepEqual(before, array.elements) {
		t.Fatal("out-of-bounds arraycopy changed data")
	}
}

func TestEvaluateOwnedStaticMethodRejectsHostEffects(t *testing.T) {
	method := ownedMethodForEmulator(1, []uint16{0x0071, 0x0000, 0x0000, 0x000c, 0x0011})
	method.AccessFlags = accessFlagStatic
	method.ReturnType = "Ljava/lang/String;"
	method.References.Methods[0] = Method{ClassName: "Ljava/lang/Runtime;", MethodName: "getRuntime", ReturnType: "Ljava/lang/Runtime;"}
	if _, result, ok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, nil, DefaultDalvikEmulatorConfig()); ok || result.Status != DalvikEmulationAbstained {
		t.Fatalf("host API admitted: %+v", result)
	}
}

func TestEvaluateOwnedStaticIntegralConversions(t *testing.T) {
	for _, tc := range []struct {
		name       string
		registers  uint16
		code       []uint16
		returnType string
		want       int64
	}{
		{"byte", 1, []uint16{0x0013, 255, 0x008d, 0x000f}, "I", -1},
		{"char", 1, []uint16{0xf012, 0x008e, 0x000f}, "I", 65535},
		{"short", 1, []uint16{0x0014, 0x8001, 0, 0x008f, 0x000f}, "I", -32767},
		{"int-to-long", 3, []uint16{0xf012, 0x0181, 0x0110}, "J", -1},
		{"long-to-int", 3, []uint16{0x0018, 1, 0, 1, 0, 0x0284, 0x020f}, "I", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			method := ownedMethodForEmulator(tc.registers, tc.code)
			method.AccessFlags, method.ReturnType = accessFlagStatic, tc.returnType
			value, result, ok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, nil, DefaultDalvikEmulatorConfig())
			if !ok || value.Kind != StaticIntegral || value.Int64 != tc.want {
				t.Fatalf("conversion = %+v / %+v; want %d", value, result, tc.want)
			}
		})
	}
}

func TestEvaluateOwnedStaticByteStoreAndArgumentTypes(t *testing.T) {
	method := ownedMethodForEmulator(3, []uint16{0x0013, 255, 0x0112, 0x004f, 0x0102, 0x0211})
	method.AccessFlags, method.ReturnType, method.Parameters, method.InsSize = accessFlagStatic, "[B", []string{"[B"}, 1
	argument := OwnedStaticValue{Kind: StaticArray, TypeName: "[B", Elements: []OwnedStaticValue{{Kind: StaticIntegral, Int64: 1}}}
	value, result, ok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, []OwnedStaticValue{argument}, DefaultDalvikEmulatorConfig())
	if !ok || value.Elements[0].Int64 != -1 || argument.Elements[0].Int64 != 1 {
		t.Fatalf("byte store did not narrow or mutated input: %+v / %+v", value, result)
	}
	argument.Elements[0] = OwnedStaticValue{Kind: StaticString, String: "wrong type"}
	if _, _, ok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, []OwnedStaticValue{argument}, DefaultDalvikEmulatorConfig()); ok {
		t.Fatal("string accepted inside byte-array argument")
	}
	wide := ownedMethodForEmulator(2, []uint16{0x0010})
	wide.AccessFlags, wide.ReturnType, wide.Parameters, wide.InsSize = accessFlagStatic, "J", []string{"J"}, 2
	value, result, ok = EvaluateOwnedStaticMethod(context.Background(), wide, nil, nil, []OwnedStaticValue{{Kind: StaticIntegral, Int64: 1 << 40}}, DefaultDalvikEmulatorConfig())
	if !ok || value.Int64 != 1<<40 {
		t.Fatalf("wide argument not bound as a register pair: %+v / %+v", value, result)
	}
}
