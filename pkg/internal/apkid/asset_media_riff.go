package apkid

import "encoding/binary"

// riffMediaEnd recognizes static WebP and PCM/float WAVE. RIFF lengths and
// chunk padding determine the boundary; the RIFF header alone is not enough.
func riffMediaEnd(data []byte, form string) int {
	if len(data) < 12 || string(data[:4]) != "RIFF" || string(data[8:12]) != form {
		return 0
	}
	end64 := uint64(binary.LittleEndian.Uint32(data[4:8])) + 8
	if end64 < 12 || end64 > uint64(len(data)) || end64%2 != 0 {
		return 0
	}
	end := int(end64)
	seen := make(map[string]bool)
	var image bool
	var blockAlign uint16
	for pos, chunks := 12, 0; pos < end; chunks++ {
		if chunks >= 4096 || end-pos < 8 {
			return 0
		}
		kind := string(data[pos : pos+4])
		size := uint64(binary.LittleEndian.Uint32(data[pos+4:]))
		pos += 8
		padded := size + size%2
		if padded > uint64(end-pos) || size%2 != 0 && data[pos+int(size)] != 0 {
			return 0
		}
		body := data[pos : pos+int(size)]
		pos += int(padded)
		if form == "WEBP" {
			if seen[kind] {
				return 0
			}
			seen[kind] = true
			switch kind {
			case "VP8 ", "VP8L":
				if image || !webpFrameHeader(kind, body) {
					return 0
				}
				image = true
			case "VP8X":
				if chunks != 0 || len(body) != 10 || body[0]&0xc3 != 0 || body[1] != 0 || body[2] != 0 || body[3] != 0 {
					return 0
				}
			case "ALPH", "ICCP", "EXIF", "XMP ":
				if !seen["VP8X"] || len(body) == 0 {
					return 0
				}
			default:
				return 0
			}
		} else {
			switch kind {
			case "fmt ":
				if blockAlign != 0 {
					return 0
				}
				blockAlign = waveBlockAlign(body)
				if blockAlign == 0 {
					return 0
				}
			case "data":
				if seen[kind] || blockAlign == 0 || size == 0 || size%uint64(blockAlign) != 0 {
					return 0
				}
				seen[kind] = true
			case "fact", "LIST", "JUNK", "PAD ", "bext", "cue ", "smpl", "iXML", "PEAK":
				// Recognized metadata/padding chunks are part of the container.
			default:
				return 0
			}
		}
	}
	if image || seen["data"] {
		return end
	}
	return 0
}

func webpFrameHeader(kind string, body []byte) bool {
	if kind == "VP8L" {
		return len(body) > 5 && body[0] == 0x2f && body[4]&0xe0 == 0
	}
	if len(body) <= 10 || string(body[3:6]) != "\x9d\x01\x2a" {
		return false
	}
	tag := uint32(body[0]) | uint32(body[1])<<8 | uint32(body[2])<<16
	partition := tag >> 5
	return tag&1 == 0 && (tag>>1)&7 <= 3 && partition > 0 && partition <= uint32(len(body)-10) &&
		binary.LittleEndian.Uint16(body[6:8])&0x3fff != 0 && binary.LittleEndian.Uint16(body[8:10])&0x3fff != 0
}

func waveBlockAlign(body []byte) uint16 {
	if len(body) < 16 {
		return 0
	}
	format := binary.LittleEndian.Uint16(body)
	channels := binary.LittleEndian.Uint16(body[2:])
	rate := binary.LittleEndian.Uint32(body[4:])
	byteRate := binary.LittleEndian.Uint32(body[8:])
	align := binary.LittleEndian.Uint16(body[12:])
	bits := binary.LittleEndian.Uint16(body[14:])
	if format == 0xfffe { // WAVE_FORMAT_EXTENSIBLE, PCM or IEEE float subformat.
		if len(body) < 40 || binary.LittleEndian.Uint16(body[16:]) < 22 ||
			string(body[26:40]) != "\x00\x00\x00\x00\x10\x00\x80\x00\x00\xaa\x00\x38\x9b\x71" {
			return 0
		}
		format = binary.LittleEndian.Uint16(body[24:])
	}
	switch format {
	case 1:
		if bits != 8 && bits != 16 && bits != 24 && bits != 32 {
			return 0
		}
	case 3:
		if bits != 32 && bits != 64 {
			return 0
		}
	default:
		return 0
	}
	if channels == 0 || rate == 0 || uint32(channels)*uint32(bits/8) != uint32(align) || uint64(rate)*uint64(align) != uint64(byteRate) {
		return 0
	}
	return align
}
