package apkloader

import (
	"context"
	"testing"
)

func TestDalvikStringIndexesUseJavaUTF16Units(t *testing.T) {
	e := &dalvikExecution{ctx: context.Background(), config: DefaultDalvikEmulatorConfig()}
	source := stringValue("a😀b", "", false)
	length := cryptoTestCall(t, e, "Ljava/lang/String;->length()I", source)
	if length.i != 4 {
		t.Fatalf("Java UTF-16 length = %d, want 4", length.i)
	}
	for index, want := range []int64{'a', 0xd83d, 0xde00, 'b'} {
		got := cryptoTestCall(t, e, "Ljava/lang/String;->charAt(I)C", source, intValue(int64(index), false, "", false))
		if got.i != want {
			t.Errorf("charAt(%d) = %#x, want %#x", index, got.i, want)
		}
	}
	suffix := cryptoTestCall(t, e, "Ljava/lang/String;->substring(I)Ljava/lang/String;", source, intValue(3, false, "", false))
	if suffix.s != "b" {
		t.Fatalf("substring(3) = %q, want b", suffix.s)
	}
	pair := cryptoTestCall(t, e, "Ljava/lang/String;->substring(II)Ljava/lang/String;", source, intValue(1, false, "", false), intValue(3, false, "", false))
	if pair.s != "😀" {
		t.Fatalf("substring(1, 3) = %q, want complete surrogate pair", pair.s)
	}
	for _, args := range [][]emuValue{
		{source, intValue(2, false, "", false)},
		{source, intValue(1, false, "", false), intValue(2, false, "", false)},
		{source, intValue(2, false, "", false), intValue(3, false, "", false)},
	} {
		desc := "Ljava/lang/String;->substring(I)Ljava/lang/String;"
		if len(args) == 3 {
			desc = "Ljava/lang/String;->substring(II)Ljava/lang/String;"
		}
		if _, _, ok := e.summarizeCall(desc, args); ok {
			t.Fatalf("isolated surrogate substring was converted to a Go string: %+v", args)
		}
	}
}

func TestDalvikCharArrayConversionRejectsIsolatedSurrogates(t *testing.T) {
	for _, chars := range [][]int64{{0xd800}, {0xdc00}, {0xd800, 'a'}} {
		array := &emuArray{typeName: "[C", elements: make([]emuValue, len(chars))}
		for i, unit := range chars {
			array.elements[i] = intValue(unit, false, "", false)
		}
		if got, ok := arrayToString(array); ok {
			t.Fatalf("isolated surrogate array became %q", got)
		}
	}
	e := &dalvikExecution{ctx: context.Background(), config: DefaultDalvikEmulatorConfig()}
	chars := cryptoTestCall(t, e, "Ljava/lang/String;->toCharArray()[C", stringValue("a😀b", "", false))
	if got, ok := arrayToString(chars.array); !ok || got != "a😀b" {
		t.Fatalf("valid UTF-16 round trip failed: %q / %t", got, ok)
	}
}
