package gameformats

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// Pickle (protocol 2) of:
// {"bg/test.png": [(0x1111^0x42424242, 0x2222^0x42424242, "")],
//  "audio/theme.ogg": [(0x3333^0x42424242, 0x4444^0x42424242, "ID3")]}
const fixturePickleHex = "80027d710028580b00000062672f746573742e706e6771015d71024a535342424a606042425800000000710387710461580f000000617564696f2f7468656d652e6f676771055d71064a717142424a060642425803000000494433710787710861752e"

func TestParseRPAIndexFixture(t *testing.T) {
	plain, err := hex.DecodeString(fixturePickleHex)
	if err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	zw.Write(plain)
	zw.Close()

	header := []byte(fmt.Sprintf("RPA-3.0 %016x 42424242\n", 0x100))
	blob := append([]byte{}, header...)
	blob = append(blob, make([]byte, 0x100-len(header))...) // index exactly at 0x100
	blob = append(blob, compressed.Bytes()...)
	blob = append(blob, make([]byte, 0x8000)...) // entry offsets/sizes point inside the file

	idx, ok := ParseRPAIndex(blob)
	if !ok {
		t.Fatal("index parse failed")
	}
	if idx.TotalFiles != 2 || len(idx.Entries) != 2 {
		t.Fatalf("entries: %+v", idx)
	}
	if idx.ByExt["png"] != 1 || idx.ByExt["ogg"] != 1 {
		t.Fatalf("byExt: %v", idx.ByExt)
	}
	// Sorted by name: audio/theme.ogg first, offset XOR-decoded.
	first := idx.Entries[0]
	if first.Name != "audio/theme.ogg" || first.Offset != 0x3333 || first.Size != 0x4444 || first.Prefix != "ID3" {
		t.Fatalf("first entry: %+v", first)
	}
	if idx.BadEntries != 0 {
		t.Fatalf("bad entries: %d", idx.BadEntries)
	}
}

func TestParseRPAIndexRejectsExecOpcodes(t *testing.T) {
	// GLOBAL opcode 'c' must be rejected, never executed.
	plain := []byte("\x80\x02cposix\nsystem\n.")
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	zw.Write(plain)
	zw.Close()
	header := []byte("RPA-3.0 0000000000000060 42424242\n")
	blob := append([]byte{}, header...)
	blob = append(blob, make([]byte, 0x60-len(header))...)
	blob = append(blob, compressed.Bytes()...)
	if _, ok := ParseRPAIndex(blob); ok {
		t.Fatal("code-executing pickle accepted")
	}
}

func TestICNSPreviewJP2(t *testing.T) {
	entry := func(typ string, payload []byte) []byte {
		b := make([]byte, 8+len(payload))
		copy(b[0:4], typ)
		binary.BigEndian.PutUint32(b[4:8], uint32(len(b)))
		copy(b[8:], payload)
		return b
	}
	jp2 := append([]byte{0, 0, 0, 0x0c}, []byte("jP  \r\n\x87\n")...)
	jp2 = append(jp2, make([]byte, 100)...)
	png := append([]byte{0x89, 'P', 'N', 'G'}, make([]byte, 10)...)
	body := append(entry("is32", []byte{1, 2, 3}), entry("ic09", jp2)...)
	body = append(body, entry("ic08", png)...)
	data := append([]byte("icns"), make([]byte, 4)...)
	binary.BigEndian.PutUint32(data[4:8], uint32(8+len(body)))
	data = append(data, body...)

	payload, mime, ostype, ok := ICNSPreview(data)
	if !ok || mime != "image/jp2" || ostype != "ic09" || len(payload) != len(jp2) {
		t.Fatalf("preview: mime=%s ostype=%s len=%d ok=%v", mime, ostype, len(payload), ok)
	}
	if _, _, _, ok := ICNSPreview([]byte("nope")); ok {
		t.Fatal("non-icns accepted")
	}
}

func TestParseRPAIndexRealHeaderShape(t *testing.T) {
	// Header-only sanity: index offset beyond data is rejected, not panics.
	blob := []byte("RPA-3.0 00000000002951e0 42424242\nMade with Ren'Py.")
	if _, ok := ParseRPAIndex(blob); ok {
		t.Fatal("out-of-range index accepted")
	}
	if !strings.HasPrefix(string(blob), "RPA-3.0") {
		t.Fatal("fixture drift")
	}
}
