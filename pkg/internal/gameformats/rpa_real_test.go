package gameformats

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRealRenPyArchivesIfPresent runs against a locally installed Ren'Py
// game (DDLC_DIR env var or the default Steam path). Skipped when absent.
// It asserts only aggregate facts (counts), never inner filenames.
func TestRealRenPyArchivesIfPresent(t *testing.T) {
	dir := os.Getenv("DDLC_DIR")
	if dir == "" {
		dir = `C:\Program Files (x86)\Steam\steamapps\common\Doki Doki Literature Club\game`
	}
	if _, err := os.Stat(filepath.Join(dir, "scripts.rpa")); err != nil {
		t.Skip("no local Ren'Py game archives")
	}
	for _, name := range []string{"scripts.rpa", "fonts.rpa", "audio.rpa", "images.rpa"} {
		idx, ok := RPAIndexFromFile(filepath.Join(dir, name))
		if !ok {
			t.Fatalf("%s: index not parsed", name)
		}
		if idx.Info.Version != "3.0" || idx.Info.Key != 0x42424242 {
			t.Fatalf("%s: header %+v", name, idx.Info)
		}
		if len(idx.Entries) == 0 || idx.BadEntries != 0 {
			t.Fatalf("%s: entries=%d bad=%d", name, len(idx.Entries), idx.BadEntries)
		}
		t.Logf("%s: files=%d entries=%d byExt=%v", name, idx.TotalFiles, len(idx.Entries), idx.ByExt)
	}
	icns := filepath.Join(filepath.Dir(dir), "DDLC.app", "Contents", "Resources", "icon.icns")
	if data, err := os.ReadFile(icns); err == nil {
		info, ok := ParseICNS(data)
		if !ok || len(info.Entries) == 0 {
			t.Fatalf("icns parse failed")
		}
		payload, mime, ostype, ok := ICNSPreview(data)
		t.Logf("icon.icns: entries=%d preview=%s ostype=%s bytes=%d ok=%v", len(info.Entries), mime, ostype, len(payload), ok)
	}
}
