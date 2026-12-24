package gameformats

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func icnsFixture() []byte {
	// "icns" + total + two entries: ic08 (16 bytes payload+hdr), is32 (8+4)
	entry := func(typ string, payload int) []byte {
		b := make([]byte, 8+payload)
		copy(b[0:4], typ)
		binary.BigEndian.PutUint32(b[4:8], uint32(8+payload))
		return b
	}
	body := append(entry("ic08", 16), entry("is32", 4)...)
	out := make([]byte, 8, 8+len(body))
	copy(out[0:4], "icns")
	binary.BigEndian.PutUint32(out[4:8], uint32(8+len(body)))
	return append(out, body...)
}

func TestParseRPAHeader(t *testing.T) {
	data := []byte("RPA-3.0 00000000002951e0 42424242\nMade with Ren'Py.")
	info, ok := ParseRPAHeader(data)
	if !ok {
		t.Fatal("valid RPA-3.0 header rejected")
	}
	if info.Version != "3.0" || info.IndexOffset != 0x2951e0 || info.Key != 0x42424242 {
		t.Fatalf("unexpected info: %+v", info)
	}
	if _, ok := ParseRPAHeader([]byte("RPA-9.9 00 00\nx")); ok {
		t.Fatal("bogus version accepted")
	}
	if _, ok := ParseRPAHeader([]byte("PK\x03\x04....")); ok {
		t.Fatal("zip accepted as RPA")
	}
}

func TestParseICNS(t *testing.T) {
	info, ok := ParseICNS(icnsFixture())
	if !ok || len(info.Entries) != 2 || info.Entries[0].Type != "ic08" || info.TotalSize != 8+24+12 {
		t.Fatalf("unexpected icns: %+v ok=%v", info, ok)
	}
	bad := icnsFixture()
	binary.BigEndian.PutUint32(bad[12:16], 999999) // first entry size overflow
	if _, ok := ParseICNS(bad); ok {
		t.Fatal("overflowing entry accepted")
	}
	if _, ok := ParseICNS([]byte("icns\x00\x00")); ok {
		t.Fatal("truncated header accepted")
	}
}

func TestProbeAndProject(t *testing.T) {
	dir := t.TempDir()
	game := filepath.Join(dir, "game")
	os.MkdirAll(game, 0o755)
	os.MkdirAll(filepath.Join(dir, "renpy"), 0o755)
	os.WriteFile(filepath.Join(game, "scripts.rpa"),
		[]byte("RPA-3.0 0000000000000100 42424242\nMade with Ren'Py."), 0o644)
	os.WriteFile(filepath.Join(dir, "DDLC.app.icns"), icnsFixture(), 0o644)
	// Renamed real header still detected by content.
	if r := ProbeFile(filepath.Join(game, "scripts.rpa")); r.Kind != KindRPA || !r.Valid {
		t.Fatalf("probe rpa: %+v", r)
	}
	if !IsRenPyProjectDir(dir) {
		t.Fatal("project dir not detected")
	}
	p := DetectProject(dir)
	if !p.IsRenPy || p.Counts[KindRPA] != 1 {
		t.Fatalf("project: %+v", p)
	}
}

func TestKindOfExt(t *testing.T) {
	cases := map[string]Kind{
		"a.RPA": KindRPA, "icon.icns": KindICNS, "s.rpy": KindRenPyScript,
		"s.rpyc": KindRenPyCompiled, "x.zip": KindUnknown,
	}
	for path, want := range cases {
		if got := KindOfExt(path); got != want {
			t.Errorf("%s: got %s want %s", path, got, want)
		}
	}
}
