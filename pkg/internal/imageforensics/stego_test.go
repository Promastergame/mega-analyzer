package imageforensics

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"
)

func buildLSBPNG(t *testing.T, msg string) []byte {
	t.Helper()
	// Solid mid-grey 64x64 RGB image; plenty of samples for the message.
	img := image.NewRGBA(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			img.Set(x, y, color.RGBA{R: 128, G: 128, B: 128, A: 255})
		}
	}
	// Embed into the flat pixel bytes in raster order (R,G,B per pixel,
	// alpha untouched): PNG decode gives the same channel order back.
	flat := img.Pix
	idx := make([]int, 0, len(flat))
	for i := 0; i < len(flat); i++ {
		if i%4 != 3 {
			idx = append(idx, i)
		}
	}
	bits := []byte(msg)
	for i := 0; i < len(bits)*8 && i < len(idx); i++ {
		bit := (bits[i/8] >> (7 - uint(i%8))) & 1
		p := idx[i]
		flat[p] = (flat[p] &^ 1) | bit
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestStegoLSBPNGRecoversHiddenText(t *testing.T) {
	msg := "SECRET MESSAGE hidden in pixels!!"
	data := buildLSBPNG(t, msg)
	rep := Analyze(data, ".png")
	if !rep.Stego.LSBChecked {
		t.Fatal("expected LSB plane check to run")
	}
	found := false
	for _, f := range rep.Stego.Findings {
		if strings.Contains(f.Excerpt, "SECRET MESSAGE") {
			found = true
		}
	}
	if !found {
		t.Fatalf("hidden LSB text not recovered, findings=%+v signals=%v", rep.Stego.Findings, rep.Stego.Signals)
	}
	if rep.Verdict != VerdictSuspicious {
		t.Fatalf("expected suspicious verdict, got %q reasons=%v", rep.Verdict, rep.Reasons)
	}
}

func TestStegoCleanPNGNoFindings(t *testing.T) {
	var buf bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 32, 32))
	for y := 0; y < 32; y++ {
		for x := 0; x < 32; x++ {
			img.Set(x, y, color.RGBA{R: uint8(x * 8), G: uint8(y * 8), B: 64, A: 255})
		}
	}
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	rep := Analyze(buf.Bytes(), ".png")
	if rep.Stego.HasHiddenText() {
		t.Fatalf("clean PNG flagged with hidden text: %+v", rep.Stego.Findings)
	}
	if rep.Verdict != VerdictOK {
		t.Fatalf("expected ok verdict, got %q reasons=%v", rep.Verdict, rep.Reasons)
	}
}

// buildPNGWithTextChunk wraps buildPNG's minimal PNG with a tEXt chunk.
func buildPNGWithTextChunk(keyword, value string) []byte {
	var b bytes.Buffer
	b.Write(pngMagic)
	writeChunk := func(ctype string, payload []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
		b.Write(lenBuf[:])
		b.WriteString(ctype)
		b.Write(payload)
		crcInput := append([]byte(ctype), payload...)
		var crcBuf [4]byte
		binary.BigEndian.PutUint32(crcBuf[:], crc32.ChecksumIEEE(crcInput))
		b.Write(crcBuf[:])
	}
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], 8)
	binary.BigEndian.PutUint32(ihdr[4:8], 8)
	ihdr[8] = 8
	ihdr[9] = 2
	writeChunk("IHDR", ihdr)
	payload := append([]byte(keyword), 0)
	payload = append(payload, value...)
	writeChunk("tEXt", payload)
	writeChunk("IEND", nil)
	return b.Bytes()
}

func TestStegoPNGTextChunk(t *testing.T) {
	data := buildPNGWithTextChunk("Comment", "this text is hidden in a png chunk")
	rep := Analyze(data, ".png")
	found := false
	for _, f := range rep.Stego.Findings {
		if f.Method == "png:tEXt" && strings.Contains(f.Excerpt, "hidden in a png chunk") {
			found = true
		}
	}
	if !found {
		t.Fatalf("png tEXt hidden text not found: %+v", rep.Stego.Findings)
	}
	if rep.Verdict != VerdictSuspicious {
		t.Fatalf("expected suspicious verdict, got %q", rep.Verdict)
	}
}

func TestStegoJPEGCommentSegment(t *testing.T) {
	// SOI + JFIF APP0 + COM + EOI.
	var b bytes.Buffer
	b.Write([]byte{0xFF, 0xD8})
	b.Write([]byte{0xFF, 0xE0, 0x00, 0x10})
	b.WriteString("JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
	msg := "hidden jpeg comment text here"
	b.Write([]byte{0xFF, 0xFE, byte((len(msg) + 2) >> 8), byte((len(msg) + 2) & 0xFF)})
	b.WriteString(msg)
	b.Write([]byte{0xFF, 0xD9})

	rep := Analyze(b.Bytes(), ".jpg")
	found := false
	for _, f := range rep.Stego.Findings {
		if f.Method == "jpeg:com" && strings.Contains(f.Excerpt, "hidden jpeg comment") {
			found = true
		}
	}
	if !found {
		t.Fatalf("jpeg COM hidden text not found: %+v", rep.Stego.Findings)
	}
	if rep.Verdict != VerdictSuspicious {
		t.Fatalf("expected suspicious verdict, got %q reasons=%v", rep.Verdict, rep.Reasons)
	}
}

func TestStegoGIFComment(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("GIF89a")
	b.Write([]byte{16, 0, 16, 0, 0, 0, 0}) // LSD 16x16, no global palette
	// Comment extension: introducer, label, sub-block, terminator.
	msg := []byte("gif hidden comment text!")
	b.Write([]byte{0x21, 0xFE, byte(len(msg))})
	b.Write(msg)
	b.Write([]byte{0x00}) // sub-block terminator
	b.Write([]byte{0x3B}) // trailer

	rep := Analyze(b.Bytes(), ".gif")
	found := false
	for _, f := range rep.Stego.Findings {
		if f.Method == "gif:comment" && strings.Contains(f.Excerpt, "gif hidden comment") {
			found = true
		}
	}
	if !found {
		t.Fatalf("gif comment hidden text not found: %+v", rep.Stego.Findings)
	}
}

func TestStegoBMPFileOrderLSB(t *testing.T) {
	const w, h = 32, 4
	msg := "BMP SECRET hidden in raw pixels"
	bpp := 24
	rowSize := ((bpp*w + 31) / 32) * 4
	pixSize := rowSize * h
	headerSize := 54
	data := make([]byte, headerSize+pixSize)
	data[0], data[1] = 'B', 'M'
	binary.LittleEndian.PutUint32(data[2:6], uint32(len(data)))
	binary.LittleEndian.PutUint32(data[10:14], uint32(headerSize))
	binary.LittleEndian.PutUint32(data[14:18], 40) // BITMAPINFOHEADER
	binary.LittleEndian.PutUint32(data[18:22], uint32(w))
	binary.LittleEndian.PutUint32(data[22:26], uint32(h))
	binary.LittleEndian.PutUint16(data[26:28], 1)
	binary.LittleEndian.PutUint16(data[28:30], uint16(bpp))
	// Fill pixel array with 0x80-ish bytes, embed in file order.
	pix := data[headerSize:]
	for i := range pix {
		pix[i] = 128
	}
	// File-order channel bytes (3 per pixel, no padding in first rows
	// until row end): embed sequentially over B,G,R bytes only.
	samples := make([]int, 0, w*h*3)
	for row := 0; row < h; row++ {
		for x := 0; x < w*3; x++ {
			samples = append(samples, row*rowSize+x)
		}
	}
	bits := []byte(msg)
	for i := 0; i < len(bits)*8 && i < len(samples); i++ {
		bit := (bits[i/8] >> (7 - uint(i%8))) & 1
		p := samples[i]
		pix[p] = (pix[p] &^ 1) | bit
	}

	rep := Analyze(data, ".bmp")
	found := false
	for _, f := range rep.Stego.Findings {
		if strings.Contains(f.Excerpt, "BMP SECRET") {
			found = true
		}
	}
	if !found {
		t.Fatalf("bmp LSB hidden text not recovered: %+v", rep.Stego.Findings)
	}
	if rep.Verdict != VerdictSuspicious {
		t.Fatalf("expected suspicious verdict, got %q reasons=%v", rep.Verdict, rep.Reasons)
	}
}

func TestChiSquarePoVEqualPairs(t *testing.T) {
	// Perfectly equalised pairs => chi2 == 0 and p == 1.
	seq := make([]byte, 0, 8192)
	for i := 0; i < 256; i += 2 {
		for j := 0; j < 16; j++ {
			seq = append(seq, byte(i), byte(i+1))
		}
	}
	chi2, df, p := chiSquarePoV(seq)
	if chi2 != 0 {
		t.Fatalf("expected chi2=0 for equal pairs, got %v", chi2)
	}
	if df < 1 || p < 0.999 {
		t.Fatalf("expected df>=1 and p~1, got df=%d p=%v", df, p)
	}
	// All mass on one side of every pair => huge chi2, p ~ 0.
	var skew []byte
	for i := 0; i < 256; i += 2 {
		for j := 0; j < 32; j++ {
			skew = append(skew, byte(i))
		}
	}
	chi2, _, p = chiSquarePoV(skew)
	if chi2 == 0 || p > 0.001 {
		t.Fatalf("expected large chi2 and p~0 for skewed pairs, got chi2=%v p=%v", chi2, p)
	}
}

func TestGammaQKnownValues(t *testing.T) {
	// Q(1, x) = exp(-x); Q(0.5, x) = erfc(sqrt(x)).
	if got, want := gammaQ(1, 2.0), 0.1353352832366127; absDiff(got, want) > 1e-9 {
		t.Fatalf("gammaQ(1,2)=%v want %v", got, want)
	}
	if got, want := gammaQ(0.5, 1.0), 0.15729920705028513; absDiff(got, want) > 1e-9 {
		t.Fatalf("gammaQ(0.5,1)=%v want %v", got, want)
	}
	// Series branch (x < a+1): Q(2, x) = exp(-x)(1+x).
	if got, want := gammaQ(2, 0.5), 0.9097959895689506; absDiff(got, want) > 1e-9 {
		t.Fatalf("gammaQ(2,0.5)=%v want %v", got, want)
	}
}

func absDiff(a, b float64) float64 {
	if a < b {
		return b - a
	}
	return a - b
}
