package apkid

import "encoding/binary"

// mp4MediaEnd recognizes bounded, non-fragmented ISO BMFF audio/video. A
// parsed movie and explicit media-data size are required; a lone ftyp or an
// open-ended mdat cannot establish what bytes actually belong to the file.
func mp4MediaEnd(data []byte, audioOnly bool) int {
	kind, body, pos := mp4Box(data)
	if kind != "ftyp" || !mp4MediaBrand(body) {
		return 0
	}
	var movie, payload bool
	for boxes := 0; pos < len(data) && boxes < 4096; boxes++ {
		kind, body, size := mp4Box(data[pos:])
		switch kind {
		case "moov":
			if movie || !mp4MediaMovie(body, audioOnly) {
				return 0
			}
			movie = true
		case "mdat":
			if len(body) == 0 {
				return 0
			}
			payload = true
		case "free", "skip", "wide":
			// Standard top-level padding boxes.
		default:
			if movie && payload {
				return pos
			}
			return 0
		}
		pos += size
	}
	if pos == len(data) && movie && payload {
		return pos
	}
	return 0
}

func mp4Box(data []byte) (kind string, body []byte, size int) {
	if len(data) < 8 {
		return "", nil, 0
	}
	n, header := uint64(binary.BigEndian.Uint32(data)), 8
	if n == 1 {
		if len(data) < 16 {
			return "", nil, 0
		}
		n, header = binary.BigEndian.Uint64(data[8:16]), 16
	}
	if n < uint64(header) || n > uint64(len(data)) {
		return "", nil, 0
	}
	return string(data[4:8]), data[header:n], int(n)
}

func mp4MediaBrand(body []byte) bool {
	if len(body) < 8 || len(body)%4 != 0 {
		return false
	}
	for i := 0; i < len(body); i += 4 {
		if i == 4 { // Minor version, not a compatible brand.
			continue
		}
		switch string(body[i : i+4]) {
		case "M4A ", "M4B ", "M4V ", "isom", "iso2", "iso4", "iso5", "iso6", "mp41", "mp42", "avc1":
			return true
		}
	}
	return false
}

func mp4MediaMovie(data []byte, audioOnly bool) bool {
	var header, media bool
	for boxes := 0; len(data) != 0; boxes++ {
		kind, body, size := mp4Box(data)
		if size == 0 || boxes >= 4096 {
			return false
		}
		switch kind {
		case "mvhd":
			if header || !mp4VersionedHeader(body, 100) {
				return false
			}
			header = true
		case "trak":
			mdia, ok := mp4Child(body, "mdia")
			if !ok {
				return false
			}
			hdlr, ok := mp4Child(mdia, "hdlr")
			if !ok || len(hdlr) < 24 || hdlr[0] != 0 {
				return false
			}
			switch string(hdlr[8:12]) {
			case "soun", "vide":
				if audioOnly && string(hdlr[8:12]) == "vide" {
					return false
				}
				mdhd, ok := mp4Child(mdia, "mdhd")
				if !ok || !mp4VersionedHeader(mdhd, 24) {
					return false
				}
				minf, ok := mp4Child(mdia, "minf")
				if !ok {
					return false
				}
				stbl, ok := mp4Child(minf, "stbl")
				if !ok {
					return false
				}
				stsd, ok := mp4Child(stbl, "stsd")
				if !ok || !mp4SampleDescription(stsd, string(hdlr[8:12])) {
					return false
				}
				media = true
			}
		case "mvex":
			return false // Fragmented movie, not a supported exemption.
		}
		data = data[size:]
	}
	return header && media
}

func mp4Child(data []byte, want string) (result []byte, found bool) {
	for boxes := 0; len(data) != 0; boxes++ {
		kind, body, size := mp4Box(data)
		if size == 0 || boxes >= 4096 {
			return nil, false
		}
		if kind == want {
			if found {
				return nil, false
			}
			result, found = body, true
		}
		data = data[size:]
	}
	return result, found
}

func mp4VersionedHeader(data []byte, minLen int) bool {
	return len(data) >= minLen && (data[0] == 0 || data[0] == 1 && len(data) >= minLen+12)
}

func mp4SampleDescription(data []byte, handler string) bool {
	if len(data) < 8 || data[0] != 0 {
		return false
	}
	count := binary.BigEndian.Uint32(data[4:8])
	if count == 0 || count > 256 {
		return false
	}
	data = data[8:]
	for range count {
		kind, body, size := mp4Box(data)
		switch kind {
		case "mp4a", "alac", "ac-3", "ec-3", "Opus", "fLaC":
			if handler != "soun" || len(body) < 28 {
				return false
			}
		case "avc1", "avc3", "hvc1", "hev1", "mp4v", "av01", "vp09":
			if handler != "vide" || len(body) < 78 {
				return false
			}
		default:
			return false
		}
		data = data[size:]
	}
	return len(data) == 0
}
