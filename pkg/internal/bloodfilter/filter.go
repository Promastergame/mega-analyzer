package bloodfilter

import (
	"bytes"
	"encoding/binary"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	_ "mega-analyzer/pkg/internal/ximage/webp"
)

// Bounds limit decompression work and memory. Unsupported or oversized images
// remain hidden until explicitly revealed; this heuristic cannot certify safety.
const MaxBytes = 16 << 20
const MaxPixels = 16_777_216

type Analysis struct {
	Width, Height int
	Sensitive     SensitiveReport
	Boxes         []SensitiveBox
}

func rgb(im image.Image, x, y int) (float64, float64, float64) {
	r, g, b, a := im.At(x, y).RGBA()
	white := uint32(65535) - a
	return float64(r+white) / 65535, float64(g+white) / 65535, float64(b+white) / 65535
}

// AssessBytes returns the same color heuristic as the standalone vision module.
// Scores are not probabilities. No image data leaves the process.
func AssessBytes(data []byte) (result PreviewAssessment) {
	result = PreviewAssessment{PolicyVersion: 2, Status: "not_checked", Blur: true, Source: "local_color_heuristic", Reason: "unsupported_or_oversized_image"}
	defer func() {
		if recover() != nil {
			result = PreviewAssessment{PolicyVersion: 2, Status: "not_checked", Blur: true, Source: "local_color_heuristic", Reason: "decode_failed"}
		}
	}()
	if len(data) == 0 || len(data) > MaxBytes {
		return
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || (format != "png" && format != "jpeg" && format != "gif" && format != "webp") || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > MaxPixels/cfg.Height {
		return
	}
	// A later animation frame can differ from the first decoded frame.
	// Keep animated or malformed GIF/APNG previews hidden rather than declaring them checked.
	// Go's PNG decoder returns only the default image, while browsers play every APNG frame.
	if format == "gif" && !singleFrameGIF(data) {
		result.Reason = "animated_or_invalid_gif"
		return
	}
	if format == "png" && !staticPNG(data) {
		result.Reason = "animated_or_invalid_png"
		return
	}
	im, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return
	}
	sensitive, boxes := SensitiveAnalyze(im)
	return AssessPreview(Analysis{Width: cfg.Width, Height: cfg.Height, Sensitive: sensitive, Boxes: boxes})
}

// staticPNG walks only the chunk table, never decompressing frames. A PNG is
// static when it has no animation control (acTL) declaring more than one
// frame and no extra frame control (fcTL) chunks; a truncated chunk table is
// treated as unverified, mirroring singleFrameGIF.
func staticPNG(b []byte) bool {
	if len(b) < 8 || string(b[:8]) != "\x89PNG\r\n\x1a\n" {
		return false
	}
	pos := 8
	frames := 0
	declared := -1
	for {
		if len(b)-pos < 12 { // length + type + CRC, empty payload
			return false
		}
		length := int64(binary.BigEndian.Uint32(b[pos : pos+4]))
		if length > int64(len(b)-pos-12) {
			return false
		}
		typ := string(b[pos+4 : pos+8])
		data := b[pos+8 : pos+8+int(length)]
		switch typ {
		case "acTL":
			if len(data) < 8 {
				return false
			}
			declared = int(binary.BigEndian.Uint32(data[:4]))
		case "fcTL":
			frames++
		case "IEND":
			if declared < 0 {
				return frames == 0
			}
			return declared == 1 && frames <= 1
		}
		pos += 12 + int(length)
	}
}

// singleFrameGIF walks only the container, never decompressing additional frames.
// Invalid/truncated containers are not considered safe to display automatically.
func singleFrameGIF(b []byte) bool {
	if len(b) < 13 || (string(b[:6]) != "GIF87a" && string(b[:6]) != "GIF89a") {
		return false
	}
	pos := 13
	if b[10]&0x80 != 0 {
		pos += 3 << (uint(b[10]&7) + 1)
	}
	if pos > len(b) {
		return false
	}
	frames := 0
	skipBlocks := func() bool {
		for {
			if pos >= len(b) {
				return false
			}
			n := int(b[pos])
			pos++
			if n == 0 {
				return true
			}
			if n > len(b)-pos {
				return false
			}
			pos += n
		}
	}
	for pos < len(b) {
		kind := b[pos]
		pos++
		switch kind {
		case 0x3b:
			return frames == 1 && pos == len(b)
		case 0x21:
			if pos >= len(b) {
				return false
			}
			pos++
			if !skipBlocks() {
				return false
			}
		case 0x2c:
			if len(b)-pos < 9 {
				return false
			}
			packed := b[pos+8]
			pos += 9
			if packed&0x80 != 0 {
				pos += 3 << (uint(packed&7) + 1)
			}
			if pos >= len(b) {
				return false
			}
			pos++ // LZW minimum code size
			if !skipBlocks() {
				return false
			}
			frames++
			if frames > 1 {
				return false
			}
		default:
			return false
		}
	}
	return false
}
