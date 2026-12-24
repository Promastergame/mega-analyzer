package report

import (
	"strings"
	"testing"
)

func TestGameArtifactCardsInHTML(t *testing.T) {
	var out strings.Builder
	item := ArtifactItem{
		ID: "art_0042", Path: "game/scripts.rpa", Type: "archive",
		Mime: "application/x-renpy-archive", Size: 2708885,
		Archive: &ArchiveArtifact{Files: []ArchiveFile{
			{Path: "bg/test.png", Size: 8738, CompressedSize: 8738},
			{Path: "audio/theme.ogg", Size: 17476, CompressedSize: 17476},
		}},
		Game: &GameArtifact{
			Format: "renpy-rpa", Version: "3.0", IndexOffset: 0x2951e0,
			Key: 0x42424242, Banner: "Made with Ren'Py.", TotalFiles: 2,
			ByExtension: map[string]int{"png": 1, "ogg": 1},
		},
		Forensic: ForensicReport{Verdict: "ok"},
	}
	writeArtifactCard(&out, item, false, false)
	page := out.String()
	for _, want := range []string{"archive (.rpa)", "Made with Ren&#39;Py.", "bg/test.png", "audio/theme.ogg", "png×1"} {
		if !strings.Contains(page, want) {
			t.Errorf("RPA card missing %q\n%s", want, page)
		}
	}

	var out2 strings.Builder
	icon := ArtifactItem{
		ID: "art_0043", Path: "DDLC.app/Contents/Resources/icon.icns", Type: "image",
		Mime: "image/x-icns", Size: 294154,
		EmbeddedDataURI: "data:image/jp2;base64,AAAA",
		Game:            &GameArtifact{Format: "icns", ICNSEntries: []ICNSEntry{{Type: "ic09", Size: 171734}, {Type: "is32", Size: 730}}},
		Forensic:        ForensicReport{Verdict: "ok"},
	}
	writeArtifactCard(&out2, icon, false, false)
	page2 := out2.String()
	for _, want := range []string{"Apple icon (.icns)", "ic09", "is32", `onerror="this.remove()"`} {
		if !strings.Contains(page2, want) {
			t.Errorf("ICNS card missing %q\n%s", want, page2)
		}
	}
}
