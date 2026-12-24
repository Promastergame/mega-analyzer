package axml

import (
	"encoding/binary"
	"testing"
)

func TestDecodeTolerantRecoversOuterSizeButRejectsInnerDamage(t *testing.T) {
	data := MinimalManifestXML()
	binary.LittleEndian.PutUint32(data[4:8], 8)
	m, err := DecodeTolerant(data)
	if err != nil || m.Package != "com.example" || len(m.Permissions) != 1 {
		t.Fatalf("size repair lost manifest evidence: %+v / %v", m, err)
	}
	binary.LittleEndian.PutUint32(data[12:16], uint32(len(data)))
	if _, err := DecodeTolerant(data); err == nil {
		t.Fatal("invalid inner chunk accepted")
	}
}
