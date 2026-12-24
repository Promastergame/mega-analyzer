package pipeline

import (
	"bytes"
	"encoding/binary"
	"io"
	"path"
	"strings"
)

// ordinaryWebPResource recognizes a complete static WebP RIFF container before
// recovery treats its compressed image bytes as an opaque code wrapper. The
// extension is irrelevant. Trailing bytes, unknown chunks, malformed chunk
// bounds and executable signatures stay eligible for ordinary carving.
func ordinaryWebPResource(reader io.ReaderAt, size int64) bool {
	if !webPResourceHeader(reader, size) {
		return false
	}
	hasImage := false
	position := int64(12)
	for chunks := 0; position < size && chunks < 256; chunks++ {
		var chunk [8]byte
		if size-position < 8 {
			return false
		}
		if _, err := reader.ReadAt(chunk[:], position); err != nil {
			return false
		}
		length := int64(binary.LittleEndian.Uint32(chunk[4:]))
		body := position + 8
		padded := length + length%2
		if padded > size-body {
			return false
		}
		switch string(chunk[:4]) {
		case "VP8 ":
			var frame [10]byte
			if hasImage || length < int64(len(frame)) {
				return false
			}
			if _, err := reader.ReadAt(frame[:], body); err != nil || frame[0]&1 != 0 ||
				!bytes.Equal(frame[3:6], []byte{0x9d, 0x01, 0x2a}) ||
				binary.LittleEndian.Uint16(frame[6:8])&0x3fff == 0 || binary.LittleEndian.Uint16(frame[8:])&0x3fff == 0 {
				return false
			}
			hasImage = true
		case "VP8L":
			var frame [5]byte
			if hasImage || length < int64(len(frame)) {
				return false
			}
			if _, err := reader.ReadAt(frame[:], body); err != nil || frame[0] != 0x2f || frame[4]&0xe0 != 0 {
				return false
			}
			hasImage = true
		case "VP8X":
			if length != 10 {
				return false
			}
		case "ALPH", "ICCP", "EXIF", "XMP ":
			// Standard image/metadata chunks are owned by the WebP container.
		default:
			return false
		}
		position = body + padded
	}
	return position == size && hasImage && !resourceExecutableSignature(reader, size)
}

func webPResourceHeader(reader io.ReaderAt, size int64) bool {
	if size < 30 || size > embeddedCodeMaxBytes {
		return false
	}
	var header [12]byte
	_, err := reader.ReadAt(header[:], 0)
	return err == nil && bytes.Equal(header[:4], []byte("RIFF")) && bytes.Equal(header[8:], []byte("WEBP")) &&
		int64(binary.LittleEndian.Uint32(header[4:8]))+8 == size
}

// mediaExtensions are the ordinary media containers found in game/web assets
// (notably RPG Maker www/ trees). When the leading bytes confirm the format
// the extension claims, the file is media, not a candidate code container:
// it must not consume the embedded-code recovery inventory (file-count and
// byte budgets) and manufacture a spurious "partial coverage" issue.
// A disguised executable keeps its chance: ordinaryMediaResource still
// refuses files that carry an executable signature anywhere inside, so
// appended/carved DEX/ELF/ZIP payloads stay eligible for recovery.
var mediaExtensions = map[string]bool{
	".m4a": true, ".ogg": true, ".mp3": true, ".wav": true,
	".png": true, ".jpg": true, ".jpeg": true, ".webp": true,
	".rpgmvo": true, ".rpgmvp": true,
}

func mediaExtensionOf(name string) string {
	return strings.ToLower(path.Ext(strings.ReplaceAll(name, "\\", "/")))
}

func isMediaExtension(ext string) bool { return mediaExtensions[ext] }

// mediaFormatOf identifies a media container from its leading bytes,
// independent of the file name. RPG Maker ports routinely ship WebP image
// data under .png names, so the extension alone cannot be trusted; the
// format is what the bytes prove. Disguised executables still fail the
// no-executable-signature check in ordinaryMediaResource.
func mediaFormatOf(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}):
		return ".png"
	case len(head) >= 3 && head[0] == 0xff && head[1] == 0xd8 && head[2] == 0xff:
		return ".jpg"
	case len(head) >= 12 && bytes.Equal(head[:4], []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WEBP")):
		return ".webp"
	case len(head) >= 12 && bytes.Equal(head[:4], []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WAVE")):
		return ".wav"
	case bytes.HasPrefix(head, []byte("OggS")):
		return ".ogg"
	case bytes.HasPrefix(head, []byte("ID3")) || isMP3FrameHeader(head):
		return ".mp3"
	case len(head) >= 8 && (bytes.Equal(head[4:8], []byte("ftyp")) || bytes.Equal(head[4:8], []byte("styp"))):
		return ".m4a"
	case bytes.HasPrefix(head, []byte("RPGMV")):
		return ".rpgmvp"
	}
	return ""
}

// isMP3FrameHeader validates the MPEG audio frame header fields beyond
// the 11-bit sync word: version and layer must not be the reserved values,
// and the bitrate/sampling indices must not be the forbidden ones. A bare
// 0xFF 0xFF prefix (common in opaque blobs) does not pass.
func isMP3FrameHeader(head []byte) bool {
	if len(head) < 4 || head[0] != 0xff || head[1]&0xe0 != 0xe0 {
		return false
	}
	if (head[1]>>3)&0x3 == 0x1 { // reserved MPEG version
		return false
	}
	if (head[1]>>1)&0x3 == 0x0 { // reserved layer
		return false
	}
	if head[2]>>4 == 0xf { // forbidden bitrate index
		return false
	}
	if (head[2]>>2)&0x3 == 0x3 { // reserved sampling frequency
		return false
	}
	return true
}

// ordinaryMediaResource recognizes a complete ordinary media file: its
// leading bytes prove a media container and it carries no executable
// signature anywhere inside. WebP keeps its stricter RIFF-chunk
// validation. The extension must be media-like (or absent/generic) — a
// media signature inside a code/container name stays eligible for the
// recovery carvers.
func ordinaryMediaResource(reader io.ReaderAt, size int64, ext string) bool {
	if size < 8 {
		return false
	}
	headLen := min(int64(16), size)
	head := make([]byte, headLen)
	if _, err := reader.ReadAt(head, 0); err != nil {
		return false
	}
	format := mediaFormatOf(head)
	if format == "" {
		return false
	}
	if format == ".webp" {
		return ordinaryWebPResource(reader, size)
	}
	if !isMediaExtension(ext) && ext != "" && ext != ".bin" && ext != ".dat" {
		return false
	}
	return !resourceExecutableSignature(reader, size)
}

// WebP metadata and even compressed-image chunks can be repurposed as wrappers.
// A cheap complete magic pass preserves those candidates for the existing
// carver, which performs the expensive independent DEX/ELF/ZIP validation.
func resourceExecutableSignature(reader io.ReaderAt, size int64) bool {
	var window [64<<10 + 3]byte
	carry := 0
	for position := int64(0); position < size; {
		readSize := int(min(int64(len(window)-carry), size-position))
		if _, err := reader.ReadAt(window[carry:carry+readSize], position); err != nil {
			return true // Read uncertainty must not suppress recovery.
		}
		part := window[:carry+readSize]
		for _, magic := range [][]byte{[]byte("dex\n"), {0x7f, 'E', 'L', 'F'}, []byte("PK\x03\x04")} {
			if bytes.Contains(part, magic) {
				return true
			}
		}
		position += int64(readSize)
		carry = min(3, len(part))
		copy(window[:carry], part[len(part)-carry:])
	}
	return false
}
