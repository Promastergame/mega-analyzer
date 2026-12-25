package imageforensics

import (
	"bytes"
	"encoding/binary"

	webpcodec "mega-analyzer/pkg/internal/ximage/webp"
)

// ═══════════════════════════════════════════════════════════════════════════════
// WEBP PARSER
//
// WEBP is a RIFF container. The total payload length is encoded in the file
// header; anything beyond that offset is suspicious trailing data, and a
// declared size larger than the actual file means the image is truncated or
// otherwise malformed.
// ═══════════════════════════════════════════════════════════════════════════════

// WEBPInfo is the parsed WEBP structure.
type WEBPInfo struct {
	Valid        bool
	TotalSize    int // declared by RIFF header (RIFF length + 8)
	Truncated    bool
	TrailingData []byte
	HasVP8       bool
	HasVP8L      bool
	HasVP8X      bool
}

// ParseWEBP performs a lightweight WEBP scan. Panic-safe.
func ParseWEBP(data []byte) (info WEBPInfo) {
	defer func() { notePanic("imageforensics.webp", recover()) }()

	if len(data) < 12 {
		return WEBPInfo{}
	}
	if !bytes.Equal(data[:4], []byte("RIFF")) || !bytes.Equal(data[8:12], []byte("WEBP")) {
		return WEBPInfo{}
	}
	info.Valid = true

	declaredSize := uint64(binary.LittleEndian.Uint32(data[4:8])) + 8 // includes RIFF header
	if declaredSize > uint64(len(data)) {
		info.Truncated = true
	} else {
		info.TotalSize = int(declaredSize)
		info.TrailingData = data[info.TotalSize:]
	}

	// Detect chunk types in the first 4 KB — sufficient for our purposes.
	limit := len(data)
	if limit > 4096 {
		limit = 4096
	}
	if bytes.Contains(data[:limit], []byte("VP8 ")) {
		info.HasVP8 = true
	}
	if bytes.Contains(data[:limit], []byte("VP8L")) {
		info.HasVP8L = true
	}
	if bytes.Contains(data[:limit], []byte("VP8X")) {
		info.HasVP8X = true
	}
	return info
}

// verifiedStaticWebP requires a complete, bounded RIFF container and a decoder
// success. The decoder can stop at the first image chunk, so check all chunk
// boundaries first. Animated and unsupported layouts stay unverified.
func verifiedStaticWebP(data []byte) bool {
	const maxWebPVerifyBytes = 16 << 20
	if len(data) < 20 || len(data) > maxWebPVerifyBytes || len(data)%2 != 0 ||
		string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" ||
		uint64(binary.LittleEndian.Uint32(data[4:8]))+8 != uint64(len(data)) {
		return false
	}
	seen := make(map[string]bool)
	var flags byte
	for pos := 12; pos < len(data); {
		if len(data)-pos < 8 {
			return false
		}
		kind := string(data[pos : pos+4])
		size := uint64(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		start := pos + 8
		padded := size + size%2
		if size == 0 || padded > uint64(len(data)-start) || seen[kind] {
			return false
		}
		end := start + int(size)
		if size%2 != 0 && data[end] != 0 {
			return false
		}
		hasImage := seen["VP8 "] || seen["VP8L"]
		switch kind {
		case "VP8X":
			// Reject the animation bit and reserved bits/bytes.
			if pos != 12 || size != 10 || data[start]&0xc3 != 0 || data[start+1] != 0 || data[start+2] != 0 || data[start+3] != 0 {
				return false
			}
			flags = data[start]
		case "VP8 ", "VP8L":
			if hasImage || (kind == "VP8 " && (flags&0x10 != 0) != seen["ALPH"]) || (kind == "VP8L" && seen["ALPH"]) {
				return false
			}
		case "ALPH":
			if flags&0x10 == 0 || hasImage || data[start]&0xc0 != 0 || (data[start]>>4)&3 > 1 {
				return false
			}
		case "ICCP":
			if flags&0x20 == 0 || hasImage || seen["ALPH"] {
				return false
			}
		case "EXIF":
			if flags&0x08 == 0 {
				return false
			}
		case "XMP ":
			if flags&0x04 == 0 {
				return false
			}
		default:
			return false
		}
		seen[kind] = true
		pos = start + int(padded)
	}
	if (!seen["VP8 "] && !seen["VP8L"]) ||
		(flags&0x20 != 0) != seen["ICCP"] || (flags&0x08 != 0) != seen["EXIF"] || (flags&0x04 != 0) != seen["XMP "] {
		return false
	}
	cfg, err := webpcodec.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width)*int64(cfg.Height) > maxStegoPixels {
		return false
	}
	img, err := webpcodec.Decode(bytes.NewReader(data))
	return err == nil && img != nil && img.Bounds().Dx() == cfg.Width && img.Bounds().Dy() == cfg.Height
}
