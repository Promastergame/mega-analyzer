package report

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Regression: the rebuilt media player must ship the flat controls
// (reverse / loop / A-B / custom range sliders), must not ship the old
// animated visualizer, and audio artifacts must embed with a playable
// MIME type (audio/mp4 for ftyp/M4A data) instead of octet-stream.
func TestAudioPlayerMarkupAndMimeRegression(t *testing.T) {
	m4a := append([]byte{0x00, 0x00, 0x00, 0x20}, append([]byte("ftypM4A "), make([]byte, 32)...)...)
	r := makeResultWithData()
	view := &ArtifactsView{
		Summary: ArtifactsSummary{Total: 1, ByType: map[string]int{"audio": 1}},
		Items: []ArtifactItem{{
			ID:              "art_0001",
			Path:            "assets/www/audio/bgm/Castle2.m4a",
			Type:            "audio",
			Mime:            "audio/mp4",
			Size:            int64(len(m4a)),
			EmbeddedDataURI: "data:audio/mp4;base64," + base64.StdEncoding.EncodeToString(m4a),
			Forensic:        ForensicReport{Verdict: "ok"},
		}},
	}
	html := NewHTMLReporter(r).WithArtifacts(view).BuildHTML()

	for _, want := range []string{
		"data-reverse", "data-loop", "data-ab", "data-seekback", "data-seekfwd",
		"art-range", "data-player-error", "audio/mp4",
		// Visible SVG close icon instead of the invisible text glyph.
		"M18 6 6 18",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("player markup missing %q", want)
		}
	}
	for _, banned := range []string{"art-visualizer", "data-visualizer", "linear-gradient(135deg,#7eb6ff,#b37eff)"} {
		if strings.Contains(html, banned) {
			t.Errorf("old AI-ish player markup still present: %s", banned)
		}
	}
	if !strings.Contains(html, "data:audio/mp4;base64,") {
		t.Errorf("audio artifact not embedded with playable audio/mp4 data URI")
	}
}
