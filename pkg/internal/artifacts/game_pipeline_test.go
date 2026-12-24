package artifacts

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const gameFixturePickleHex = "80027d710028580b00000062672f746573742e706e6771015d71024a535342424a606042425800000000710387710461580f000000617564696f2f7468656d652e6f676771055d71064a717142424a060642425803000000494433710787710861752e"

func gameRPAFixture(t *testing.T) []byte {
	t.Helper()
	plain, err := hex.DecodeString(gameFixturePickleHex)
	if err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	zw.Write(plain)
	zw.Close()
	header := []byte(fmt.Sprintf("RPA-3.0 %016x 42424242\nMade with Ren'Py.", 0x100))
	blob := append([]byte{}, header...)
	blob = append(blob, make([]byte, 0x100-len(header))...)
	blob = append(blob, compressed.Bytes()...)
	blob = append(blob, make([]byte, 0x8000)...)
	return blob
}

func gameICNSFixture() []byte {
	entry := func(typ string, payload []byte) []byte {
		b := make([]byte, 8+len(payload))
		copy(b[0:4], typ)
		binary.BigEndian.PutUint32(b[4:8], uint32(len(b)))
		copy(b[8:], payload)
		return b
	}
	jp2 := append([]byte{0, 0, 0, 0x0c}, []byte("jP  \r\n\x87\n")...)
	jp2 = append(jp2, make([]byte, 200)...)
	body := append(entry("ic08", jp2), entry("is32", []byte{1, 2, 3})...)
	data := append([]byte("icns"), make([]byte, 4)...)
	binary.BigEndian.PutUint32(data[4:8], uint32(8+len(body)))
	return append(data, body...)
}

func TestPipelineGameArtifacts(t *testing.T) {
	dir := t.TempDir()
	game := filepath.Join(dir, "game")
	os.MkdirAll(game, 0o755)
	os.WriteFile(filepath.Join(game, "scripts.rpa"), gameRPAFixture(t), 0o644)
	os.WriteFile(filepath.Join(game, "script.rpy"), []byte("label start:\n    \"hello\"\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "DDLC.app", "Contents", "Resources"), 0o755)
	os.WriteFile(filepath.Join(dir, "DDLC.app", "Contents", "Resources", "icon.icns"), gameICNSFixture(), 0o644)

	view, err := Build(Options{ExtractedDir: dir, OutputDir: t.TempDir(), MaxFileMB: 10, BudgetMB: 200})
	if err != nil {
		t.Fatal(err)
	}
	if view == nil {
		t.Fatal("nil view")
	}
	var rpa, icns, rpyFound bool
	for _, item := range view.Items {
		switch {
		case strings.HasSuffix(item.Path, ".rpa"):
			rpaFound := true
			_ = rpaFound
			if item.Type != "archive" || item.Game == nil || item.Game.Format != "renpy-rpa" {
				t.Fatalf("rpa item: %+v", item)
			}
			if item.EmbeddedDataURI != "" || item.ExternalPath != "" {
				t.Fatalf("rpa raw blob must not be embedded/copied: %+v", item)
			}
			if item.Archive == nil || len(item.Archive.Files) != 2 {
				t.Fatalf("rpa listing: %+v", item.Archive)
			}
			if item.Game.ByExtension["png"] != 1 || item.Game.TotalFiles != 2 {
				t.Fatalf("rpa game: %+v", item.Game)
			}
			rpa = true
		case strings.HasSuffix(item.Path, ".icns"):
			if item.Type != "image" || item.Game == nil || item.Game.Format != "icns" {
				t.Fatalf("icns item: %+v", item)
			}
			if !strings.HasPrefix(item.EmbeddedDataURI, "data:image/jp2;base64,") {
				t.Fatalf("icns preview not embedded: %q...", item.EmbeddedDataURI[:min(40, len(item.EmbeddedDataURI))])
			}
			icns = true
		case strings.HasSuffix(item.Path, ".rpy"):
			if item.Type != "code" || item.Code == nil || item.Code.Language != "renpy" {
				t.Fatalf("rpy item: %+v", item)
			}
			rpyFound = true
		}
	}
	if !rpa || !icns || !rpyFound {
		t.Fatalf("missing artifacts rpa=%v icns=%v rpy=%v items=%+v", rpa, icns, rpyFound, view.Items)
	}
}
