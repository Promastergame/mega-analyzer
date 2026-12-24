package apkid

import "encoding/binary"

// oggMediaEnd accepts a complete single-stream Vorbis or Opus Ogg file. Page
// lacing, sequence numbers, CRCs and the end-of-stream flag define its bounds.
func oggMediaEnd(data []byte) int {
	var serial uint32
	var continued bool
	for pos, seq := 0, uint32(0); len(data)-pos >= 27; seq++ {
		page := data[pos:]
		flags, segs := page[5], int(page[26])
		if string(page[:4]) != "OggS" || page[4] != 0 || flags&^7 != 0 || segs == 0 || segs > len(page)-27 ||
			binary.LittleEndian.Uint32(page[18:22]) != seq || (flags&1 != 0) != continued {
			return 0
		}
		lacing := page[27 : 27+segs]
		size := 27 + segs
		for _, lace := range lacing {
			size += int(lace)
		}
		if size > len(page) || oggChecksum(page[:size]) != binary.LittleEndian.Uint32(page[22:26]) {
			return 0
		}
		if seq == 0 {
			if flags != 2 || segs != 1 || lacing[0] == 255 || !oggAudioHeader(page[28:size]) {
				return 0
			}
			serial = binary.LittleEndian.Uint32(page[14:18])
		} else if flags&2 != 0 || serial != binary.LittleEndian.Uint32(page[14:18]) {
			return 0
		}
		pos += size
		continued = lacing[segs-1] == 255
		if flags&4 != 0 {
			if continued {
				return 0
			}
			return pos
		}
	}
	return 0
}

func oggAudioHeader(packet []byte) bool {
	return len(packet) >= 19 && string(packet[:8]) == "OpusHead" && packet[8] > 0 && packet[8] <= 15 && packet[9] > 0 ||
		len(packet) == 30 && string(packet[:7]) == "\x01vorbis" && binary.LittleEndian.Uint32(packet[7:11]) == 0 &&
			packet[11] > 0 && binary.LittleEndian.Uint32(packet[12:16]) > 0 && packet[29]&1 != 0
}

var oggCRCTable = func() [256]uint32 {
	var table [256]uint32
	for i := range table {
		v := uint32(i) << 24
		for range 8 {
			if v&0x80000000 != 0 {
				v = (v << 1) ^ 0x04c11db7
			} else {
				v <<= 1
			}
		}
		table[i] = v
	}
	return table
}()

func oggChecksum(page []byte) uint32 {
	var crc uint32
	for i, b := range page {
		if i >= 22 && i < 26 {
			b = 0
		}
		crc = crc<<8 ^ oggCRCTable[byte(crc>>24)^b]
	}
	return crc
}

// mp3MediaEnd requires consecutive MPEG Layer III frames, not just an ID3
// tag or a sync word. Free-format audio is intentionally left unclassified.
func mp3MediaEnd(data []byte) int {
	pos := 0
	if len(data) >= 10 && string(data[:3]) == "ID3" {
		version, flags := data[3], data[5]
		if version < 2 || version > 4 || data[4] == 0xff || flags&byte(0xff>>version) != 0 {
			return 0
		}
		pos = 10
		size := 0
		for _, b := range data[6:10] {
			if b&0x80 != 0 {
				return 0
			}
			size = size<<7 | int(b)
		}
		pos += size
		if version == 4 && flags&0x10 != 0 {
			if len(data)-pos < 10 || string(data[pos:pos+3]) != "3DI" {
				return 0
			}
			pos += 10
		}
	}
	var stream byte
	frames := 0
	for len(data)-pos >= 4 {
		n, key := mp3FrameSize(data[pos:])
		if n == 0 || n > len(data)-pos || frames != 0 && key != stream {
			break
		}
		pos += n
		frames++
		stream = key
	}
	if frames < 3 {
		return 0
	}
	if len(data)-pos >= 128 && string(data[pos:pos+3]) == "TAG" {
		pos += 128
	}
	return pos
}

func mp3FrameSize(data []byte) (size int, stream byte) {
	version := (data[1] >> 3) & 3
	layer := (data[1] >> 1) & 3
	index := data[2] >> 4
	rate := (data[2] >> 2) & 3
	if data[0] != 0xff || data[1]&0xe0 != 0xe0 || version == 1 || layer != 1 || index == 0 || index == 15 || rate == 3 || data[3]&3 == 2 {
		return 0, 0
	}
	hz := [...]int{44100, 48000, 32000}[rate]
	factor := 144000
	var kbps int
	if version == 3 {
		kbps = [...]int{0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320}[index]
	} else {
		kbps = [...]int{0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160}[index]
		factor = 72000
		hz /= 2
		if version == 0 {
			hz /= 2
		}
	}
	size = factor*kbps/hz + int((data[2]>>1)&1)
	sideInfo := 32
	if data[3]>>6 == 3 {
		sideInfo = 17
	}
	if version != 3 {
		sideInfo = sideInfo/2 + 1
	}
	if data[1]&1 == 0 {
		sideInfo += 2 // CRC after the header.
	}
	if size <= 4+sideInfo {
		return 0, 0
	}
	return size, version<<2 | rate
}
