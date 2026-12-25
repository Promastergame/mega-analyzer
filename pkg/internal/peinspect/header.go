package peinspect

import (
	"encoding/binary"
	"io"
)

// HasImageHeader recognizes PE32/PE32+ images by their DOS, COFF and optional
// headers, not by an MZ prefix or file extension. It reads only fixed-size
// header regions; Inspect is still required to validate sections and metadata.
func HasImageHeader(r io.ReaderAt, size int64) bool {
	var dos [64]byte
	if size < int64(len(dos)) {
		return false
	}
	if _, err := r.ReadAt(dos[:], 0); err != nil || string(dos[:2]) != "MZ" {
		return false
	}
	off := int64(binary.LittleEndian.Uint32(dos[0x3c:]))
	var coff [24]byte
	if off < int64(len(dos)) || off > size-int64(len(coff)) {
		return false
	}
	if _, err := r.ReadAt(coff[:], off); err != nil || string(coff[:4]) != "PE\x00\x00" {
		return false
	}
	sections := int64(binary.LittleEndian.Uint16(coff[6:]))
	optSize := int64(binary.LittleEndian.Uint16(coff[20:]))
	optOff := off + int64(len(coff))
	if sections > 512 || optSize < 96 || optSize+sections*40 > size-optOff {
		return false
	}
	var magic [2]byte
	if _, err := r.ReadAt(magic[:], optOff); err != nil {
		return false
	}
	return binary.LittleEndian.Uint16(magic[:]) == 0x10b ||
		binary.LittleEndian.Uint16(magic[:]) == 0x20b && optSize >= 112
}
