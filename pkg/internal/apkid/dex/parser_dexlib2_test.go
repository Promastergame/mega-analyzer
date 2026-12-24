package dex

import (
	"encoding/binary"
	"testing"
)

func dexWithMapOrder(version string, mapOrder []uint16) []byte {
	const header = 112
	size := header + 4 + len(mapOrder)*12
	data := make([]byte, size)
	copy(data[0:4], "dex\n")
	copy(data[4:7], version)
	binary.LittleEndian.PutUint32(data[32:36], uint32(size))
	binary.LittleEndian.PutUint32(data[40:44], 0x12345678)
	binary.LittleEndian.PutUint32(data[52:56], header) // map_off
	binary.LittleEndian.PutUint32(data[56:60], 0)      // string_ids_size
	binary.LittleEndian.PutUint32(data[112:116], uint32(len(mapOrder)))
	for i, t := range mapOrder {
		off := 116 + i*12
		binary.LittleEndian.PutUint16(data[off:off+2], t)
		binary.LittleEndian.PutUint32(data[off+4:off+8], 1)
		binary.LittleEndian.PutUint32(data[off+8:off+12], uint32(header))
	}
	return data
}

// A 035 DEX with debug_info before code_item and no
// annotation_set_ref_list is the dexlib2 (smali/apktool) writer
// layout — the tail-DEX repack fingerprint. The dx layout (debug
// right after code) must not be misread as dexlib2.
func TestInferCompilerDexlib2Structural(t *testing.T) {
	dexlib2Order := []uint16{0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x2002, 0x1001, 0x2005, 0x2004, 0x1003, 0x2006, 0x2003, 0x2001, 0x2000, 0x1000}
	info, err := ParseDEX(dexWithMapOrder("035", dexlib2Order))
	if err != nil {
		t.Fatal(err)
	}
	if info.Compiler != "dexlib2" {
		t.Fatalf("035 debug-before-code layout: got %q (%s), want dexlib2", info.Compiler, info.CompilerEvidence)
	}

	dxOrder := []uint16{0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x2002, 0x2001, 0x2003, 0x1000}
	info, err = ParseDEX(dexWithMapOrder("035", dxOrder))
	if err != nil {
		t.Fatal(err)
	}
	if info.Compiler == "dexlib2" {
		t.Fatalf("dx layout (debug after code) misread as dexlib2: %q", info.CompilerEvidence)
	}
}
