package dex

import (
	"encoding/binary"
	"testing"
)

func TestCompilerWriterFingerprints(t *testing.T) {
	// String IDs remain lexical (a, b), while their backing data is b, a.
	b := testDEX()
	b = append(b, make([]byte, 8)...)
	b = append(b, 1, 'b', 0, 1, 'a', 0)
	binary.LittleEndian.PutUint32(b[56:], 2)
	binary.LittleEndian.PutUint32(b[60:], headerSize)
	binary.LittleEndian.PutUint32(b[headerSize:], headerSize+11)
	binary.LittleEndian.PutUint32(b[headerSize+4:], headerSize+8)
	binary.LittleEndian.PutUint32(b[32:], uint32(len(b)))
	info, err := ParseDEX(b)
	if err != nil || info.Compiler != "dexlib 1.x" || info.CompilerEvidence == "" {
		t.Fatalf("writer layout not recognized: %+v, %v", info, err)
	}
	// Invalid offsets must never establish a writer fingerprint.
	binary.LittleEndian.PutUint32(b[headerSize:], 0xffffffff)
	info, _ = ParseDEX(b)
	if info.Compiler == "dexlib 1.x" {
		t.Fatal("malformed string offsets attributed to dexlib")
	}

	order := []uint16{TypeHeaderItem, TypeStringIDItem, TypeTypeIDItem, TypeProtoIDItem, TypeFieldIDItem, TypeMethodIDItem, TypeClassDefItem, TypeCodeItem, TypeDebugInfoItem, TypeTypeList, TypeStringDataItem}
	info = &DEXInfo{MapOrder: order}
	if got := inferCompiler(info); got != "r8 without marker" {
		t.Fatalf("R8 writer layout mistaken for %q", got)
	}
	info.StringPool = []string{`~~R8{"compilation-mode":"release"}`}
	if got := inferCompiler(info); got != "d8/r8" {
		t.Fatalf("present compiler marker ignored: %q", got)
	}
	info = &DEXInfo{StringPool: []string{"some ordinary string"}}
	if got := inferCompiler(info); got != "" {
		t.Fatalf("marker absence alone attributed compiler: %q", got)
	}
}

func TestCompilerMarkerOutsideDecodedPoolDoesNotBecomeMissingMarker(t *testing.T) {
	order := []uint16{TypeHeaderItem, TypeStringIDItem, TypeTypeIDItem, TypeProtoIDItem, TypeFieldIDItem, TypeMethodIDItem, TypeClassDefItem, TypeCodeItem, TypeDebugInfoItem, TypeTypeList}
	b := testDEX()
	binary.LittleEndian.PutUint32(b[52:], uint32(len(b)))
	b = append(b, make([]byte, 4+12*len(order))...)
	binary.LittleEndian.PutUint32(b[headerSize:], uint32(len(order)))
	for i, typ := range order {
		binary.LittleEndian.PutUint16(b[headerSize+4+12*i:], typ)
	}
	// A bounded decoder may omit this string. The full bytes still show that
	// marker absence cannot be asserted.
	b = append(b, []byte(`~~D8{"compilation-mode":"release"}`)...)
	binary.LittleEndian.PutUint32(b[32:], uint32(len(b)))
	info, err := ParseDEX(b)
	if err != nil || info.Compiler != "d8/r8" {
		t.Fatalf("marker outside decoded pool ignored: %+v %v", info, err)
	}
}
