package imageforensics

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"image"
	"image/jpeg"
	"image/png"
	"slices"
	"strings"
	"testing"
)

func TestRasterMismatchIsInformationalOnlyForVerifiedImages(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 3, 2))
	var pngData, jpegData bytes.Buffer
	if err := png.Encode(&pngData, img); err != nil {
		t.Fatal(err)
	}
	if err := jpeg.Encode(&jpegData, img, nil); err != nil {
		t.Fatal(err)
	}
	// A 3x2 solid-color VP8L image produced by Pillow/libwebp.
	webp, err := base64.StdEncoding.DecodeString("UklGRh4AAABXRUJQVlA4TBEAAAAvAkAAAAfQq4bUsP+BiOh/AAA=")
	if err != nil {
		t.Fatal(err)
	}
	malformedWebP := slices.Clone(webp)
	binary.LittleEndian.PutUint32(malformedWebP[16:], 0xff) // chunk exceeds the otherwise intact RIFF
	truncatedWebP := slices.Clone(webp[:len(webp)-4])
	noPixelsWebP := slices.Clone(webp[:26])
	binary.LittleEndian.PutUint32(noPixelsWebP[4:], uint32(len(noPixelsWebP)-8))
	binary.LittleEndian.PutUint32(noPixelsWebP[16:], 5) // valid VP8L header and padding, but no coded pixels
	noPixelsWebP[25] = 0

	for _, tt := range []struct {
		name, ext, verdict string
		data               []byte
	}{
		{"png-as-jpeg", ".jpg", VerdictInformational, pngData.Bytes()},
		{"jpeg-as-webp", ".webp", VerdictInformational, jpegData.Bytes()},
		{"webp-as-png", ".png", VerdictInformational, webp},
		{"gif-extension", ".gif", VerdictUnusualStructure, webp},
		{"png-without-idat", ".jpg", VerdictUnusualStructure, buildPNG(nil)},
		{"png-bad-crc", ".webp", VerdictSuspicious, buildPNGBadCRC()},
		{"jpeg-without-pixels", ".png", VerdictUnusualStructure, buildJPEG(nil)},
		{"jpeg-without-eoi", ".png", VerdictUnusualStructure, jpegData.Bytes()[:jpegData.Len()-2]},
		{"webp-truncated-container", ".png", VerdictUnusualStructure, truncatedWebP},
		{"webp-malformed-chunk", ".png", VerdictUnusualStructure, malformedWebP},
		{"webp-without-pixels", ".png", VerdictUnusualStructure, noPixelsWebP},
		{"webp-with-overlay", ".png", VerdictPossibleEmbedded, append(slices.Clone(webp), []byte("bytes after image")...)},
		{"jpeg-with-zip-overlay", ".png", VerdictPotentiallyUnsafe, append(slices.Clone(jpegData.Bytes()), []byte("PK\x03\x04")...)},
		{"zip-not-image", ".png", VerdictPotentiallyUnsafe, []byte("PK\x03\x04")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rep := Analyze(tt.data, tt.ext)
			if rep.Verdict != tt.verdict || !rep.MimeMismatch || len(rep.Reasons) == 0 ||
				!strings.Contains(rep.Reasons[0], "file extension does not match detected MIME") {
				t.Fatalf("want %q and visible mismatch evidence, got %+v", tt.verdict, rep)
			}
			if tt.name == "webp-truncated-container" && !rep.Truncated {
				t.Fatal("truncation signal lost")
			}
			if tt.name == "jpeg-with-zip-overlay" && !slices.Contains(rep.PolyglotSignals, "ZIP") {
				t.Fatal("overlay signature lost")
			}
		})
	}
}

func TestProgressiveJPEGOverlayPreserved(t *testing.T) {
	// A 3x2 solid-color grayscale progressive JPEG produced by Pillow/libjpeg.
	data, err := base64.StdEncoding.DecodeString(`/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkS
Ew8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wgALCAAC
AAMBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAABf/aAAgBAQAAAAEr/8QAFBABAAAA
AAAAAAAAAAAAAAAAAP/aAAgBAQABBQJ//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/a
AAgBAQAGPwJ//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPyF//9oACAEB
AAAAEP8A/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxB//9k=`)
	if err != nil {
		t.Fatal(err)
	}
	if rep := Analyze(data, ".png"); rep.Verdict != VerdictInformational {
		t.Fatalf("valid multiscanned image not verified: %+v", rep)
	}
	rep := Analyze(append(data, []byte("PK\x03\x04")...), ".png")
	if rep.Verdict != VerdictPotentiallyUnsafe || rep.TrailingData != 4 || !slices.Contains(rep.PolyglotSignals, "ZIP") {
		t.Fatalf("progressive image overlay was lost: %+v", rep)
	}
}
