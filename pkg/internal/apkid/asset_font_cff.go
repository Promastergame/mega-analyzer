package apkid

import "encoding/binary"

// sfntCFF validates the CFF/CFF2 header, index framing, and the Top DICT's
// CharStrings reference. It checks glyph count without interpreting the glyph
// drawing programs or following subroutine calls.
func sfntCFF(data []byte, version byte, glyphs int) bool {
	if len(data) < 4 || data[0] != version || data[1] != 0 {
		return false
	}
	header := int(data[2])
	if header < 4 || header > len(data) {
		return false
	}
	var top, rest []byte
	var count int
	var ok bool
	if version == 1 {
		if data[3] == 0 || data[3] > 4 {
			return false
		}
		var name []byte
		rest, name, count, ok = sfntCFFIndex(data[header:], version)
		if !ok || count != 1 || len(name) == 0 {
			return false
		}
		rest, top, count, ok = sfntCFFIndex(rest, version)
		if !ok || count != 1 || len(top) == 0 {
			return false
		}
		rest, _, _, ok = sfntCFFIndex(rest, version) // String INDEX.
		if !ok {
			return false
		}
	} else {
		if header < 5 {
			return false
		}
		size := int(binary.BigEndian.Uint16(data[3:5]))
		if size == 0 || size > len(data)-header {
			return false
		}
		top, rest = data[header:header+size], data[header+size:]
	}
	rest, _, _, ok = sfntCFFIndex(rest, version) // Global Subr INDEX.
	if !ok {
		return false
	}
	offset, fdArray := sfntCFFDictOffsets(top)
	minOffset := len(data) - len(rest)
	if offset < minOffset || offset >= len(data) {
		return false
	}
	rest, _, count, ok = sfntCFFIndex(data[offset:], version)
	if !ok || count != glyphs {
		return false
	}
	if version == 2 {
		if fdArray < minOffset || fdArray >= len(data) || fdArray >= offset && fdArray < len(data)-len(rest) {
			return false
		}
		rest, _, count, ok = sfntCFFIndex(data[fdArray:], version)
		return ok && count > 0 && (fdArray > offset || len(data)-len(rest) <= offset)
	}
	return true
}

func sfntCFFIndex(data []byte, version byte) (rest, first []byte, count int, ok bool) {
	var n uint64
	if version == 2 {
		if len(data) < 4 {
			return nil, nil, 0, false
		}
		n = uint64(binary.BigEndian.Uint32(data))
		data = data[4:]
	} else {
		if len(data) < 2 {
			return nil, nil, 0, false
		}
		n = uint64(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if n == 0 {
		return data, nil, 0, true
	}
	if len(data) < 2 || data[0] == 0 || data[0] > 4 {
		return nil, nil, 0, false
	}
	width := uint64(data[0])
	end := 1 + (n+1)*width
	if end > uint64(len(data)) {
		return nil, nil, 0, false
	}
	body := data[end:]
	var last, firstEnd uint64
	for i, p := uint64(0), uint64(1); i <= n; i, p = i+1, p+width {
		var off uint64
		for _, b := range data[p : p+width] {
			off = off<<8 | uint64(b)
		}
		if off == 0 || off-1 > uint64(len(body)) || i == 0 && off != 1 || off < last {
			return nil, nil, 0, false
		}
		if i == 1 {
			firstEnd = off - 1
		}
		last = off
	}
	return body[last-1:], body[:firstEnd], int(n), true
}

func sfntCFFDictOffsets(dict []byte) (charStrings, fdArray int) {
	operand, operands := 0, 0
	integer := false
	for len(dict) > 0 {
		b := dict[0]
		dict = dict[1:]
		if b <= 27 {
			var dst *int
			switch b {
			case 17:
				dst = &charStrings
			case 12:
				if len(dict) == 0 {
					return 0, 0
				}
				if dict[0] == 36 {
					dst = &fdArray
				}
				dict = dict[1:] // Two-byte operator.
			}
			if dst != nil {
				if *dst != 0 || operands != 1 || !integer || operand <= 0 {
					return 0, 0
				}
				*dst = operand
			}
			operands = 0
			continue
		}
		operands++
		if operands > 513 {
			return 0, 0
		}
		integer = true
		switch {
		case b == 28 || b == 29:
			width := 2
			if b == 29 {
				width = 4
			}
			if len(dict) < width {
				return 0, 0
			}
			if width == 2 {
				operand = int(int16(binary.BigEndian.Uint16(dict)))
			} else {
				operand = int(int32(binary.BigEndian.Uint32(dict)))
			}
			dict = dict[width:]
		case b == 30:
			integer = false
			for len(dict) > 0 && dict[0]&15 != 15 && dict[0]>>4 != 15 {
				dict = dict[1:]
			}
			if len(dict) == 0 {
				return 0, 0
			}
			dict = dict[1:]
		case b >= 32 && b <= 246:
			operand = int(b) - 139
		case b >= 247 && b <= 254:
			if len(dict) == 0 {
				return 0, 0
			}
			if b <= 250 {
				operand = 108 + 256*(int(b)-247) + int(dict[0])
			} else {
				operand = -108 - 256*(int(b)-251) - int(dict[0])
			}
			dict = dict[1:]
		default:
			return 0, 0
		}
	}
	if operands != 0 {
		return 0, 0
	}
	return charStrings, fdArray
}
