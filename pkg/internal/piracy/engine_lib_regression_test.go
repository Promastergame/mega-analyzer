package piracy

import (
	"context"
	"testing"

	"mega-analyzer/pkg/internal/configs"
	"mega-analyzer/pkg/internal/types"
)

// Regression: WebAudio._unlocked in stock rpg_core.js is the standard
// mobile WebView audio-unlock flag, not a premium-unlock mod marker.
// The same token in custom plugin code still counts.
func TestWebAudioUnlockedInEngineFileIsNotPiracy(t *testing.T) {
	d, err := NewDetectorFromBytes(configs.PiracySites())
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("WebAudio._unlocked = true;\nfunction onTouch() {}\n")

	r, err := d.Analyze(context.Background(), "assets/www/js/rpg_core.js", content, types.FileTypeText)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if f.Pattern == "_unlocked" {
			t.Fatalf("WebAudio._unlocked in rpg_core.js became piracy evidence: %+v", r.Findings)
		}
	}

	r2, err := d.Analyze(context.Background(), "assets/www/js/plugins/Cheat.js", content, types.FileTypeText)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range r2.Findings {
		if f.Pattern == "_unlocked" {
			found = true
		}
	}
	if !found {
		t.Fatalf("catch-all _unlocked lost in custom plugin code: %+v", r2.Findings)
	}
}
