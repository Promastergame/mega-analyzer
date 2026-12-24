package bloodfilter

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/png"
	"math/rand"
	"os"
	"testing"
)

func pngBytes(t *testing.T, im image.Image) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, im); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func TestTexturedAndSolid(t *testing.T) {
	solid := image.NewRGBA(image.Rect(0, 0, 128, 128))
	texture := image.NewRGBA(solid.Bounds())
	rng := rand.New(rand.NewSource(42))
	palette := []color.RGBA{{0x6e, 0, 8, 255}, {0x82, 0x14, 0x18, 255}, {0x94, 0x18, 0x1a, 255}, {0x64, 0, 0x0d, 255}, {0x75, 0x0f, 0x1a, 255}, {0x50, 0x0a, 0x0c, 255}}
	for y := 0; y < 128; y++ {
		for x := 0; x < 128; x++ {
			solid.SetRGBA(x, y, color.RGBA{0x82, 0x14, 0x18, 255})
			texture.SetRGBA(x, y, palette[rng.Intn(len(palette))])
		}
	}
	if p := AssessBytes(pngBytes(t, solid)); p.Status != "checked" || p.Blur {
		t.Fatalf("solid: %+v", p)
	}
	if p := AssessBytes(pngBytes(t, texture)); p.Status != "checked" || !p.Blur {
		t.Fatalf("texture: %+v", p)
	}
}
func TestUnknownHiddenAndWebPDecoded(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("invalid"), make([]byte, MaxBytes+1)} {
		if p := AssessBytes(data); p.Status != "not_checked" || !p.Blur {
			t.Fatalf("not fail-closed: %+v", p)
		}
	}
	data, err := os.ReadFile("../../../decisionai/blood.webp")
	if err != nil {
		t.Fatal(err)
	}
	if p := AssessBytes(data); p.Status != "checked" {
		t.Fatalf("webp not decoded: %+v", p)
	}
}
func TestOversizedDimensionsHidden(t *testing.T) {
	im := image.NewRGBA(image.Rect(0, 0, 1, 1))
	data := pngBytes(t, im)
	// PNG IHDR claims a huge width. Config decode reads the size before pixels.
	data[16], data[17], data[18], data[19] = 0x7f, 0xff, 0xff, 0xff
	if p := AssessBytes(data); p.Status != "not_checked" || !p.Blur {
		t.Fatalf("oversized image: %+v", p)
	}
}

func pngChunk(typ string, payload []byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint32(len(payload)))
	b.WriteString(typ)
	b.Write(payload)
	_ = binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(append([]byte(typ), payload...)))
	return b.Bytes()
}

// insertAPNG splices acTL/fcTL chunks after IHDR (offset 33), as a browser
// would expect; Go's png decoder ignores them and returns the default image.
func insertAPNG(t *testing.T, data []byte, frames int) []byte {
	t.Helper()
	actl := make([]byte, 8)
	binary.BigEndian.PutUint32(actl[:4], uint32(frames))
	var extra bytes.Buffer
	extra.Write(pngChunk("acTL", actl))
	fctl := make([]byte, 26)
	for i := 0; i < frames; i++ {
		extra.Write(pngChunk("fcTL", fctl))
	}
	out := make([]byte, 0, len(data)+extra.Len())
	out = append(out, data[:33]...)
	out = append(out, extra.Bytes()...)
	out = append(out, data[33:]...)
	return out
}

func TestAnimatedPNGHidden(t *testing.T) {
	data := pngBytes(t, image.NewRGBA(image.Rect(0, 0, 128, 128)))
	if p := AssessBytes(insertAPNG(t, data, 2)); p.Status != "not_checked" || !p.Blur {
		t.Fatalf("animated PNG exposed: %+v", p)
	}
	if p := AssessBytes(insertAPNG(t, data, 1)); p.Status != "checked" {
		t.Fatalf("single-frame APNG rejected: %+v", p)
	}
}

func TestAnimatedGIFHidden(t *testing.T) {
	palette := color.Palette{color.Black, color.White}
	frame := image.NewPaletted(image.Rect(0, 0, 2, 2), palette)
	var b bytes.Buffer
	if err := gif.EncodeAll(&b, &gif.GIF{Image: []*image.Paletted{frame, frame}, Delay: []int{1, 1}}); err != nil {
		t.Fatal(err)
	}
	p := AssessBytes(b.Bytes())
	if p.Status != "not_checked" || !p.Blur {
		t.Fatalf("animated GIF exposed: %+v", p)
	}
	b.Reset()
	if err := gif.Encode(&b, frame, nil); err != nil {
		t.Fatal(err)
	}
	if p := AssessBytes(b.Bytes()); p.Status != "checked" {
		t.Fatalf("static GIF rejected: %+v", p)
	}
}
