package apkid

import (
	"bytes"
	"encoding/binary"
	"image/jpeg"
	"image/png"
	"path"
	"strings"
)

// matchingMediaEnd returns the end of a validated media prefix only when the
// format matches the filename. Unsupported or malformed files keep the ordinary
// entropy check. The scanner's regular content rules still see all bytes.
func matchingMediaEnd(name string, data []byte) int {
	// Bound validation independently of a caller's configurable file-size cap.
	if len(data) > 32<<20 {
		return 0
	}
	ext := strings.ToLower(path.Ext(name))
	switch ext {
	case ".png":
		return pngMediaEnd(data)
	case ".jpg", ".jpeg":
		return jpegMediaEnd(data)
	case ".webp":
		return riffMediaEnd(data, "WEBP")
	case ".wav":
		return riffMediaEnd(data, "WAVE")
	case ".ogg", ".oga":
		return oggMediaEnd(data)
	case ".mp3":
		return mp3MediaEnd(data)
	case ".m4a", ".mp4":
		return mp4MediaEnd(data, ext == ".m4a")
	case ".ttf", ".otf":
		return sfntMediaEnd(data, ext == ".otf")
	}
	// WOFF2 remains opaque: its Brotli-compressed and possibly transformed
	// table stream cannot be validated using the available dependencies.
	return 0
}

// Cap decoded image sizes before using a decoder that allocates pixel buffers.
const maxMediaImagePixels = 4 << 20

func pngMediaEnd(data []byte) int {
	// Preflight the mandatory first chunk before decoding. Decode verifies the
	// chunk lengths/order, CRCs and compressed image and stops at a parsed IEND;
	// a marker inside a chunk is never a boundary.
	if len(data) < 33 || string(data[:8]) != "\x89PNG\r\n\x1a\n" || string(data[8:16]) != "\x00\x00\x00\x0dIHDR" {
		return 0
	}
	width := uint64(binary.BigEndian.Uint32(data[16:20]))
	height := uint64(binary.BigEndian.Uint32(data[20:24]))
	if width == 0 || height == 0 || width*height > maxMediaImagePixels {
		return 0
	}
	r := bytes.NewReader(data)
	if _, err := png.Decode(r); err != nil {
		return 0
	}
	return len(data) - r.Len()
}

func jpegMediaEnd(data []byte) int {
	if len(data) < 4 || data[0] != 0xff || data[1] != 0xd8 {
		return 0
	}
	// Walk the marker stream instead of searching for EOI in arbitrary data.
	// APP/COM segments can themselves contain complete JPEG thumbnails.
	inScan, sawScan := false, false
	for pos := 2; pos < len(data); {
		if data[pos] != 0xff {
			if !inScan {
				return 0
			}
			pos++
			continue
		}
		for pos < len(data) && data[pos] == 0xff {
			pos++
		}
		if pos == len(data) {
			return 0
		}
		marker := data[pos]
		pos++
		switch {
		case marker == 0 || marker >= 0xd0 && marker <= 0xd7:
			if !inScan {
				return 0
			}
			continue
		case marker == 0xd9:
			if !sawScan {
				return 0
			}
			r := bytes.NewReader(data[:pos])
			cfg, err := jpeg.DecodeConfig(r)
			if err != nil || cfg.Width == 0 || cfg.Height == 0 || uint64(cfg.Width)*uint64(cfg.Height) > maxMediaImagePixels {
				return 0
			}
			r.Reset(data[:pos])
			if _, err := jpeg.Decode(r); err != nil {
				return 0
			}
			return pos
		case marker == 0xd8 || marker < 0xc0 || len(data)-pos < 2:
			return 0
		}
		size := int(binary.BigEndian.Uint16(data[pos:]))
		if size < 2 || size > len(data)-pos {
			return 0
		}
		pos += size
		inScan = marker == 0xda
		sawScan = sawScan || inScan
	}
	return 0
}
