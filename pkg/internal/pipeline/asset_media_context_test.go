package pipeline

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func staticWebPFixture() []byte {
	data := append([]byte("RIFF\x00\x00\x00\x00WEBPVP8 \x0a\x00\x00\x00"), []byte{0, 0, 0, 0x9d, 0x01, 0x2a, 1, 0, 1, 0}...)
	binary.LittleEndian.PutUint32(data[4:8], uint32(len(data)-8))
	return data
}

func TestWebPResourcesDoNotConsumeCodeRecoveryInventory(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "assets", "lottie", "edit", "lasso", "images")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 70; i++ {
		if err := os.WriteFile(filepath.Join(directory, fmt.Sprintf("img_%d.webp", i)), staticWebPFixture(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	dex := embeddedTestDEX()
	if err := os.WriteFile(filepath.Join(root, "assets", "payload.webp"), dex, 0600); err != nil {
		t.Fatal(err)
	}
	assets, _, issues := readEmbeddedAssets(root)
	if len(issues) != 0 || len(assets) != 1 || !bytes.Equal(assets["assets/payload.webp"], dex) {
		t.Fatalf("ordinary WebP images consumed the recovery budget or concealed a disguised DEX: assets=%d issues=%+v", len(assets), issues)
	}
	payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{
		"assets/lottie/edit/lasso/images/img_2.webp": staticWebPFixture(),
	})
	if len(payloads) != 0 || len(issues) != 0 {
		t.Fatalf("ordinary WebP became a recovery source: %+v / %+v", payloads, issues)
	}
}

func TestMixedAnimationAssetsAreReadBeforeInventoryBudget(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "assets", "lottie")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 109; i++ {
		if err := os.WriteFile(filepath.Join(directory, fmt.Sprintf("animation_%03d.json", i)), []byte(`{"v":"5.10.2","layers":[]}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// A JSON-looking wrapper keeps its lexical place among ordinary resources;
	// neither its extension nor the preceding resource count hides its DEX.
	wrapped := append([]byte(`{"image":"opaque"}`), embeddedTestDEX()...)
	if err := os.WriteFile(filepath.Join(directory, "zz_payload.json"), wrapped, 0600); err != nil {
		t.Fatal(err)
	}
	assets, _, issues := readEmbeddedAssets(root)
	if len(assets) != 110 || len(issues) != 0 {
		t.Fatalf("mixed resource bundle was not fully read: assets=%d issues=%+v", len(assets), issues)
	}
	payloads, issues := discoverEmbeddedAssetCode(assets)
	if len(payloads) != 1 || payloads[0].kind != "dex" || len(issues) != 0 {
		t.Fatalf("resource inventory concealed appended DEX: payloads=%+v issues=%+v", payloads, issues)
	}
}

func TestAssetInventoryStillReportsUnreadResourceAfter256Slots(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "assets")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= embeddedAssetMaxFiles; i++ {
		if err := os.WriteFile(filepath.Join(directory, fmt.Sprintf("animation_%03d.json", i)), []byte(`{"layers":[]}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	assets, _, issues := readEmbeddedAssets(root)
	if len(assets) != embeddedAssetMaxFiles || len(issues) != 1 || issues[0].Source != fmt.Sprintf("assets/animation_%03d.json", embeddedAssetMaxFiles) {
		t.Fatalf("unread assets lost honest partial coverage: assets=%d issues=%+v", len(assets), issues)
	}
}

func TestWebPWithAppendedExecutableStillGetsCarved(t *testing.T) {
	data := append(staticWebPFixture(), embeddedTestDEX()...)
	payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{"assets/image.webp": data})
	if len(issues) != 0 || len(payloads) != 1 || payloads[0].kind != "dex" {
		t.Fatalf("WebP trailing executable was suppressed: %+v / %+v", payloads, issues)
	}
}

func TestWebPImageAndMetadataChunksWithExecutableStillGetCarved(t *testing.T) {
	for _, tc := range []struct {
		chunk, kind string
		payload     []byte
	}{
		{"VP8 ", "dex", embeddedTestDEX()},
		{"EXIF", "dex", embeddedTestDEX()},
		{"XMP ", "elf", embeddedTestELF()},
	} {
		t.Run(tc.chunk, func(t *testing.T) {
			data := staticWebPFixture()
			if tc.chunk == "VP8 " {
				data = append(data, tc.payload...)
				binary.LittleEndian.PutUint32(data[16:20], uint32(len(data)-20))
			} else {
				data = append(data, []byte(tc.chunk)...)
				var chunkLength [4]byte
				binary.LittleEndian.PutUint32(chunkLength[:], uint32(len(tc.payload)))
				data = append(data, chunkLength[:]...)
				data = append(data, tc.payload...)
			}
			if len(tc.payload)%2 != 0 {
				data = append(data, 0)
			}
			binary.LittleEndian.PutUint32(data[4:8], uint32(len(data)-8))
			if ordinaryWebPResource(bytes.NewReader(data), int64(len(data))) {
				t.Fatal("executable inside RIFF-owned image/metadata bytes bypassed recovery")
			}
			payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{"assets/image.webp": data})
			if len(issues) != 0 || len(payloads) != 1 || payloads[0].kind != tc.kind {
				t.Fatalf("WebP chunk executable was suppressed: %+v / %+v", payloads, issues)
			}
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, "assets"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "assets", "image.webp"), data, 0600); err != nil {
				t.Fatal(err)
			}
			assets, _, issues := readEmbeddedAssets(root)
			if len(issues) != 0 || !bytes.Equal(assets["assets/image.webp"], data) {
				t.Fatalf("WebP chunk executable was excluded from asset inventory: assets=%d issues=%+v", len(assets), issues)
			}
		})
	}
}

func TestWebPExecutableMagicGateCoversReadBoundaries(t *testing.T) {
	data := bytes.Repeat([]byte{0xa5}, 128<<10)
	copy(data[(64<<10)+1:], []byte("dex\n"))
	if !resourceExecutableSignature(bytes.NewReader(data), int64(len(data))) {
		t.Fatal("cross-window executable signature was missed")
	}
}
