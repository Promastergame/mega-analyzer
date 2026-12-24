package apkloader

import (
	"math"
	"testing"
)

func TestJavaArgumentRegistersCollapseWideWords(t *testing.T) {
	words := []uint16{4, 5, 6, 7, 8}
	got := javaArgumentRegisters(words, []string{"J", "D", "I"})
	want := []uint16{4, 6, 8}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("argument %d register = %d, want %d", i, got[i], want[i])
		}
	}
}

func TestJavaArgumentRegistersRejectMalformedWidePair(t *testing.T) {
	words := []uint16{4, 7, 8}
	got := javaArgumentRegisters(words, []string{"J", "I"})
	if len(got) != len(words) || got[1] != 7 {
		t.Fatalf("malformed wide pair was rewritten: %v", got)
	}
}

// MIR keeps float and double constants as their raw bit patterns.
func floatImm(bits uint32) int64  { return int64(int32(bits)) }
func doubleImm(bits uint64) int64 { return int64(bits) }

func TestJavaConstantDecodesFloatBits(t *testing.T) {
	gen := &PseudocodeGenerator{}
	cases := []struct {
		dataType MIRDataType
		imm      int64
		hint     uint8
		want     string
	}{
		{TypeFloat, floatImm(0x41200000), 0, "10.0f"},
		{TypeFloat, floatImm(0x7f800000), 0, "Float.POSITIVE_INFINITY"},
		{TypeFloat, floatImm(0xff800000), 0, "Float.NEGATIVE_INFINITY"},
		{TypeFloat, floatImm(0x7fc00000), 0, "Float.NaN"},
		{TypeDouble, doubleImm(0x4004000000000000), 0, "2.5d"},
		{TypeDouble, doubleImm(0xbff8000000000000), 0, "-1.5d"},
		{TypeDouble, doubleImm(0x7ff8000000000000), 0, "Double.NaN"},
		{TypeInt, -7, 0, "-7"},
		// Untyped words take the type of their uses.
		{TypeInt, floatImm(0x42800000), 0, "1115684864"},
		{TypeInt, floatImm(0x42800000), javaAsFloat, "64.0f"},
		{TypeInt, floatImm(0x42800000), javaAsFloat | javaAsInt, "1115684864"},
		{TypeLong, doubleImm(0x4014000000000000), javaAsDouble, "5.0d"},
		{TypeInt, 0, javaAsRef, "null"},
		{TypeInt, 0, javaAsRef | javaAsInt, "0"},
		{TypeInt, 1, javaAsBool, "true"},
		{TypeInt, 2, javaAsBool, "2"},
	}
	for _, tc := range cases {
		got := gen.javaLiteral(&MIRInsn{Kind: MIR_CONST, ConstKind: ConstLit, DataType: tc.dataType, Imm: tc.imm}, tc.hint)
		if got != tc.want {
			t.Errorf("constant type %d bits %#x hint %#x = %q, want %q", tc.dataType, tc.imm, tc.hint, got, tc.want)
		}
	}
	if math.Float32frombits(0x41200000) != 10 {
		t.Fatal("test fixture does not encode 10f")
	}
}

func TestJavaCatchHeader(t *testing.T) {
	cases := []struct {
		types []string
		want  string
	}{
		{[]string{"Ljava/lang/UnsatisfiedLinkError;"}, "catch UnsatisfiedLinkError"},
		{[]string{"Ljava/lang/Throwable;", ""}, "catch catch-all"},
		{[]string{"Ljava/lang/Throwable;"}, "catch Throwable"},
		{[]string{"Ljava/io/IOException;", "Ljava/io/IOException;", ""}, "catch IOException | catch-all"},
	}
	for _, tc := range cases {
		if got := javaCatchHeader(tc.types); got != tc.want {
			t.Errorf("javaCatchHeader(%v) = %q, want %q", tc.types, got, tc.want)
		}
	}
}
