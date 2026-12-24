package artifacts

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPipelineSurfacesHiddenImageText(t *testing.T) {
	dir := t.TempDir()
	img := image.NewRGBA(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			img.Set(x, y, color.RGBA{R: 128, G: 128, B: 128, A: 255})
		}
	}
	msg := []byte("PIPELINE SECRET hidden text here")
	idx := make([]int, 0, len(img.Pix))
	for i := range img.Pix {
		if i%4 != 3 {
			idx = append(idx, i)
		}
	}
	for i := 0; i < len(msg)*8 && i < len(idx); i++ {
		bit := (msg[i/8] >> (7 - uint(i%8))) & 1
		p := idx[i]
		img.Pix[p] = (img.Pix[p] &^ 1) | bit
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "res"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "res", "secret.png"), buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	view, err := Build(Options{
		ExtractedDir: dir,
		OutputDir:    t.TempDir(),
		MaxFileMB:    10,
		BudgetMB:     200,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Items) == 0 {
		t.Fatal("expected at least one artifact item")
	}
	item := view.Items[0]
	joined := strings.Join(item.Forensic.HiddenText, " ")
	if !strings.Contains(joined, "PIPELINE SECRET") {
		t.Fatalf("hidden text not surfaced on artifact card: hidden=%q reasons=%v", item.Forensic.HiddenText, item.Forensic.Reasons)
	}
	if item.Forensic.Verdict != "suspicious" {
		t.Fatalf("expected suspicious verdict, got %q", item.Forensic.Verdict)
	}
}
