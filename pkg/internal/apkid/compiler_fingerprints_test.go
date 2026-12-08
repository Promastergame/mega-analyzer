package apkid

import (
	"encoding/binary"
	"testing"
)

func TestScanR8WithoutMarkerUsesSpecificFingerprint(t *testing.T) {
	order := []uint16{0, 1, 2, 3, 4, 5, 6, 0x2001, 0x2003, 0x1001, 0x2002}
	b := make([]byte, 112+4+12*len(order))
	copy(b, "dex\n039\x00")
	binary.LittleEndian.PutUint32(b[32:], uint32(len(b)))
	binary.LittleEndian.PutUint32(b[40:], 0x12345678)
	binary.LittleEndian.PutUint32(b[52:], 112)
	binary.LittleEndian.PutUint32(b[112:], uint32(len(order)))
	for i, typ := range order {
		binary.LittleEndian.PutUint16(b[116+12*i:], typ)
	}
	rep, err := Scan(writeFakeAPK(t, map[string][]byte{"classes.dex": b}))
	if err != nil {
		t.Fatal(err)
	}
	mustHaveID(t, rep, "compiler.r8_no_marker")
	for _, m := range rep.Matches {
		if m.ID == "compiler.dx" {
			t.Fatal("R8 code/debug layout incorrectly reported as dx")
		}
	}
}

func TestScanDexlib1WriterFingerprint(t *testing.T) {
	b := make([]byte, 126)
	copy(b, "dex\n039\x00")
	binary.LittleEndian.PutUint32(b[32:], uint32(len(b)))
	binary.LittleEndian.PutUint32(b[40:], 0x12345678)
	binary.LittleEndian.PutUint32(b[56:], 2)
	binary.LittleEndian.PutUint32(b[60:], 112)
	binary.LittleEndian.PutUint32(b[112:], 123)
	binary.LittleEndian.PutUint32(b[116:], 120)
	copy(b[120:], []byte{1, 'b', 0, 1, 'a', 0})
	rep, err := Scan(writeFakeAPK(t, map[string][]byte{"classes.dex": b}))
	if err != nil {
		t.Fatal(err)
	}
	mustHaveID(t, rep, "compiler.dexlib1")
	if rep.PrimaryCompiler != "dexlib 1.x (writer fingerprint)" {
		t.Fatalf("missing writer in compiler summary: %q", rep.PrimaryCompiler)
	}
}
