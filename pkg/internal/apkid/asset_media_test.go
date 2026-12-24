package apkid

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mediaNoise(size int) []byte {
	data := make([]byte, size)
	rng := rand.New(rand.NewPCG(1234, 5678))
	for i := range data {
		data[i] = byte(rng.Uint32())
	}
	return data
}

func testAssetPNG(t *testing.T, noisy bool) []byte {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, 320, 320))
	if noisy {
		copy(img.Pix, mediaNoise(len(img.Pix)))
	}
	var dst bytes.Buffer
	if err := png.Encode(&dst, img); err != nil {
		t.Fatal(err)
	}
	return dst.Bytes()
}

func testPNGChunk(kind string, body []byte) []byte {
	chunk := make([]byte, len(body)+12)
	binary.BigEndian.PutUint32(chunk, uint32(len(body)))
	copy(chunk[4:], kind)
	copy(chunk[8:], body)
	binary.BigEndian.PutUint32(chunk[8+len(body):], crc32.ChecksumIEEE(chunk[4:8+len(body)]))
	return chunk
}

func testAssetWAVE(size int) []byte {
	data := make([]byte, 44+size)
	copy(data, "RIFF")
	binary.LittleEndian.PutUint32(data[4:], uint32(len(data)-8))
	copy(data[8:], "WAVEfmt ")
	binary.LittleEndian.PutUint32(data[16:], 16)
	binary.LittleEndian.PutUint16(data[20:], 1) // PCM
	binary.LittleEndian.PutUint16(data[22:], 1) // mono
	binary.LittleEndian.PutUint32(data[24:], 22050)
	binary.LittleEndian.PutUint32(data[28:], 22050)
	binary.LittleEndian.PutUint16(data[32:], 1)
	binary.LittleEndian.PutUint16(data[34:], 8)
	copy(data[36:], "data")
	binary.LittleEndian.PutUint32(data[40:], uint32(size))
	copy(data[44:], mediaNoise(size))
	return data
}

func TestEncryptedAssetMedia(t *testing.T) {
	validPNG := testAssetPNG(t, true)
	smallPNG := testAssetPNG(t, false)
	pngOverlay := append(bytes.Clone(smallPNG), mediaNoise(58<<10)...)
	fakeHeader := mediaNoise(52 << 10)
	copy(fakeHeader, validPNG[:8])
	badCRC := bytes.Clone(validPNG)
	badCRC[len(badCRC)-1] ^= 1
	validWAVE := testAssetWAVE(60 << 10)
	badRIFF := bytes.Clone(validWAVE)
	binary.LittleEndian.PutUint32(badRIFF[4:], 0xffffffff)
	quietWAVE := testAssetWAVE(96 << 10)
	clear(quietWAVE[44:])

	cases := []struct {
		name string
		data []byte
		want string // required evidence substring; empty means no match
	}{
		{"clean.PNG", validPNG, ""},
		{"clean.wav", validWAVE, ""},
		{"wrong-type.jpg", validPNG, "entropy="},
		{"opaque.bin", validPNG, "entropy="},
		{"opaque-landmark.png", fakeHeader, "entropy="},
		{"bad-crc.png", badCRC, "entropy="},
		{"truncated.png", validPNG[:len(validPNG)-12], "entropy="},
		{"bad-length.wav", badRIFF, "entropy="},
		{"opaque-52k.bin", mediaNoise(52 << 10), "entropy="},
		{"overlay-after-small.png", pngOverlay, fmt.Sprintf("media ends at offset %d", len(smallPNG))},
		{"overlay-after-large.png", append(bytes.Clone(validPNG), mediaNoise(4<<10)...), fmt.Sprintf("media ends at offset %d", len(validPNG))},
		{"overlay-after-riff.wav", append(bytes.Clone(validWAVE), mediaNoise(4<<10)...), fmt.Sprintf("media ends at offset %d", len(validWAVE))},
		{"overlay-after-quiet.wav", append(bytes.Clone(quietWAVE), mediaNoise(4<<10)...), fmt.Sprintf("media ends at offset %d", len(quietWAVE))},
		{"padding-after-image.png", append(bytes.Clone(validPNG), make([]byte, 4<<10)...), ""},
	}

	for _, tt := range cases {
		highEntropy := ShannonEntropy(tt.data[:min(len(tt.data), 64<<10)]) >= 7.8
		if want := tt.name != "overlay-after-quiet.wav"; highEntropy != want {
			t.Fatalf("fixture %s leading entropy: high=%t, want %t", tt.name, highEntropy, want)
		}
	}
	files := make(map[string][]byte)
	for _, tt := range cases {
		files["assets/media/"+tt.name] = tt.data
	}
	root := t.TempDir()
	for name, data := range files {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for targetKind, target := range map[string]string{"archive": writeFakeAPK(t, files), "extracted": root} {
		t.Run(targetKind, func(t *testing.T) {
			report, err := Scan(target)
			if err != nil {
				t.Fatal(err)
			}
			hits := make(map[string]string)
			for _, m := range report.Matches {
				if m.ID == "packer.encrypted_asset" {
					hits[m.File] = m.Evidence
				}
			}
			for _, tt := range cases {
				got := hits["assets/media/"+tt.name]
				if tt.want == "" && got != "" || tt.want != "" && !strings.Contains(got, tt.want) {
					t.Errorf("%s: encrypted_asset evidence %q, want %q", tt.name, got, tt.want)
				}
			}
			if len(report.Files) < len(cases) {
				t.Errorf("media entries must still be scanned: got %d coverage records, want at least %d", len(report.Files), len(cases))
			}
		})
	}
}

func TestMediaBoundaryIgnoresEmbeddedMarkers(t *testing.T) {
	t.Run("PNG", func(t *testing.T) {
		img := testAssetPNG(t, true)
		// A private ancillary chunk has arbitrary contents, including bytes
		// identical to a complete IEND chunk; this is not a chunk boundary.
		metadata := testPNGChunk("prIv", img[len(img)-12:])
		file := append(bytes.Clone(img[:33]), metadata...)
		file = append(file, img[33:]...)
		assertMediaBoundary(t, "image.png", file)
	})
	t.Run("JPEG", func(t *testing.T) {
		var buf bytes.Buffer
		if err := jpeg.Encode(&buf, image.NewGray(image.Rect(0, 0, 32, 32)), nil); err != nil {
			t.Fatal(err)
		}
		img := buf.Bytes()
		file := append(bytes.Clone(img[:2]), 0xff, 0xfe, 0x00, 0x04, 0xff, 0xd9)
		file = append(file, img[2:]...)
		assertMediaBoundary(t, "image.jpeg", file)
	})
}

func assertMediaBoundary(t *testing.T, name string, file []byte) {
	t.Helper()
	if end := matchingMediaEnd(name, append(bytes.Clone(file), mediaNoise(4<<10)...)); end != len(file) {
		t.Fatalf("%s: media boundary %d, want %d", name, end, len(file))
	}
	if end := matchingMediaEnd(name, file[:len(file)-1]); end != 0 {
		t.Fatalf("%s: truncated media recognized at %d", name, end)
	}
}

func TestMediaBoundaryWebPAndAudio(t *testing.T) {
	// Small encoder outputs: a solid-colored WebP and silent Opus/AAC.
	fixtures := map[string]string{
		"image.webp": "UklGRjwAAABXRUJQVlA4IDAAAADQAQCdASoQABAAAgA0JaACdLoB+AADsAD+8Oj3/yC5YXXI1/8gP+QH/ID/+PIAAAA=",
		"tone.ogg":   "T2dnUwACAAAAAAAAAAD/tA2aAAAAAG40v+8BE09wdXNIZWFkAQE4AYC7AAAAAABPZ2dTAAAAAAAAAAAAAP+0DZoBAAAAlZDcxgE8T3B1c1RhZ3MMAAAATGF2ZjYzLjEuMTAyAQAAABwAAABlbmNvZGVyPUxhdmM2My4xLjEwMiBsaWJvcHVzT2dnUwAEOBAAAAAAAAD/tA2aAgAAAJsp3rEFAwMDAwP4//74//74//74//74//4=",
		"tone.m4a":   "AAAAHGZ0eXBNNEEgAAACAE00QSBpc29taXNvMgAAAwZtb292AAAAbG12aGQAAAAAAAAAAAAAAAAAAFYiAAAG5AABAAABAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAACMXRyYWsAAABcdGtoZAAAAAMAAAAAAAAAAAAAAAEAAAAAAAAG5AAAAAAAAAAAAAAAAQEAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAACRlZHRzAAAAHGVsc3QAAAAAAAAAAQAABuQAAAQAAAEAAAAAAaltZGlhAAAAIG1kaGQAAAAAAAAAAAAAAAAAAFYiAAAK5FXEAAAAAAAtaGRscgAAAAAAAAAAc291bgAAAAAAAAAAAAAAAFNvdW5kSGFuZGxlcgAAAAFUbWluZgAAABBzbWhkAAAAAAAAAAAAAAAkZGluZgAAABxkcmVmAAAAAAAAAAEAAAAMdXJsIAAAAAEAAAEYc3RibAAAAGpzdHNkAAAAAAAAAAEAAABabXA0YQAAAAAAAAABAAAAAAAAAAAAAQAQAAAAAFYiAAAAAAA2ZXNkcwAAAAADgICAJQABAASAgIAXQBUAAAAAAQ2IAAAGrAWAgIAFE4hW5QAGgICAAQIAAAAgc3R0cwAAAAAAAAACAAAAAgAABAAAAAABAAAC5AAAABxzdHNjAAAAAAAAAAEAAAABAAAAAwAAAAEAAAAgc3RzegAAAAAAAAAAAAAAAwAAABMAAAAEAAAABAAAABRzdGNvAAAAAAAAAAEAAAMyAAAAGnNncGQBAAAAcm9sbAAAAAIAAAAB//8AAAAcc2JncAAAAAByb2xsAAAAAQAAAAMAAAABAAAAYXVkdGEAAABZbWV0YQAAAAAAAAAhaGRscgAAAAAAAAAAbWRpcmFwcGwAAAAAAAAAAAAAAAAsaWxzdAAAACSpdG9vAAAAHGRhdGEAAAABAAAAAExhdmY2My4xLjEwMgAAAAhmcmVlAAAAI21kYXTcAExhdmM2My4xLjEwMgACMEAOARggBwEYIAc=",
	}
	for name, encoded := range fixtures {
		file, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		assertMediaBoundary(t, name, file)
	}

	// MPEG-1 Layer III, 128 kbps/44.1 kHz, 417-byte unpadded frames.
	// Zeroed side information and samples describe silence.
	frame := make([]byte, 417)
	copy(frame, []byte{0xff, 0xfb, 0x90, 0x00})
	audio := bytes.Repeat(frame, 3)
	assertMediaBoundary(t, "tone.mp3", audio)
}

func FuzzMatchingMediaEnd(f *testing.F) {
	for _, name := range []string{"x.png", "x.jpg", "x.webp", "x.wav", "x.ogg", "x.mp3", "x.m4a", "x.ttf", "x.otf", "x.woff2"} {
		f.Add(name, []byte("invalid media"))
	}
	f.Add("x.png", []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\xff\xff\xff\xff\xff\xff\xff\xff\x08\x02\x00\x00\x00whatever"))
	f.Add("x.webp", []byte("RIFF\xff\xff\xff\xffWEBP"))
	f.Add("x.ttf", testSFNTFile("\x00\x01\x00\x00", testSFNTTables("\x00\x01\x00\x00")))
	f.Add("x.otf", testSFNTFile("OTTO", testSFNTTables("OTTO")))
	f.Fuzz(func(t *testing.T, name string, data []byte) {
		if end := matchingMediaEnd(name, data); end < 0 || end > len(data) {
			t.Fatalf("invalid media boundary %d for %d bytes", end, len(data))
		}
	})
}
