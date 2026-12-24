package pipeline

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Regression: an ordinary .m4a sound effect (valid ftyp box) sitting in a
// large RPG Maker www/ tree must not consume the 256-file recovery
// inventory and surface as the sole "partial code coverage" culprit, while
// a DEX disguised under a media extension is still admitted.
func TestOrdinaryMediaAssetsDoNotConsumeRecoveryInventory(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "assets", "www", "audio", "se")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	m4a := []byte{0x00, 0x00, 0x00, 0x20, 'f', 't', 'y', 'p', 'M', '4', 'A', ' ', 0x00, 0x00, 0x00, 0x00}
	m4a = append(m4a, bytes.Repeat([]byte{0x42, 0x13, 0x37}, 64)...)
	for i := 0; i < 300; i++ {
		if err := os.WriteFile(filepath.Join(directory, fmt.Sprintf("Shot%d.m4a", i+1)), m4a, 0600); err != nil {
			t.Fatal(err)
		}
	}
	dex := embeddedTestDEX()
	if err := os.WriteFile(filepath.Join(root, "assets", "payload.webp"), dex, 0600); err != nil {
		t.Fatal(err)
	}
	assets, _, issues := readEmbeddedAssets(root)
	if len(issues) != 0 || len(assets) != 1 || !bytes.Equal(assets["assets/payload.webp"], dex) {
		t.Fatalf("ordinary .m4a effects consumed the recovery budget or hid a disguised DEX: assets=%d issues=%+v", len(assets), issues)
	}
}

func TestOrdinaryMediaFixturesSkippedAndAppendedDEXCarved(t *testing.T) {
	fixtures := map[string][]byte{
		"assets/www/audio/se/Shot3.m4a":     {0x00, 0x00, 0x00, 0x20, 'f', 't', 'y', 'p', 'M', '4', 'A', ' ', 0x01, 0x02, 0x03, 0x04, 0x05},
		"assets/www/audio/se/hit.ogg":       append([]byte("OggS\x00\x02"), bytes.Repeat([]byte{0x11, 0x22}, 32)...),
		"assets/www/audio/bgm/theme.mp3":    append([]byte("ID3\x03\x00\x00\x00\x00\x00\x21"), bytes.Repeat([]byte{0x33}, 48)...),
		"assets/www/audio/se/click.wav":     append([]byte("RIFF\x24\x00\x00\x00WAVEfmt "), bytes.Repeat([]byte{0x44}, 48)...),
		"assets/www/img/pictures/face.png":  append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, bytes.Repeat([]byte{0x55}, 48)...),
		"assets/www/img/system/bg.jpg":      append([]byte{0xff, 0xd8, 0xff, 0xe0}, bytes.Repeat([]byte{0x66}, 48)...),
		"assets/www/img/pictures/ev.rpgmvp": append([]byte("RPGMV\x00\x00\x00\x00\x03\x01\x00"), bytes.Repeat([]byte{0x77}, 48)...),
		"assets/www/audio/bgm/song.rpgmvo":  append([]byte("RPGMV\x00\x00\x00\x00\x03\x01\x00"), bytes.Repeat([]byte{0x18}, 48)...),
		// WebP image data shipped under a .png name (common in RPG Maker
		// ports): the container bytes prove the format, not the extension.
		"assets/www/img/pictures/A-1_19-1.png": staticWebPFixture(),
	}
	for name, data := range fixtures {
		payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{name: data})
		if len(payloads) != 0 || len(issues) != 0 {
			t.Errorf("ordinary media %s became a recovery source: payloads=%+v issues=%+v", name, payloads, issues)
		}
	}
	// A media extension is not a hiding place: an appended validated DEX is
	// carved because the file carries an executable signature.
	data := append(append([]byte{}, fixtures["assets/www/audio/se/Shot3.m4a"]...), embeddedTestDEX()...)
	payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{"assets/www/audio/se/Shot3.m4a": data})
	if len(issues) != 0 || len(payloads) != 1 || payloads[0].kind != "dex" {
		t.Fatalf("DEX appended to .m4a was suppressed: %+v / %+v", payloads, issues)
	}
}
