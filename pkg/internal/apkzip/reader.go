package apkzip

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sort"
)

// RecoveryInfo describes malformed ZIP64 metadata that was safely ignored or
// recovered. Recent Go versions already ignore unnecessary short fields; older
// readers may need the central-directory overlay. Names are bounded evidence,
// not a full inventory. The source archive is never changed.
type RecoveryInfo struct {
	MalformedZIP64Entries int
	EntryNames            []string
	// EmptyZIP64Entries is the subset with missing required ZIP64 sizes
	// recovered from independently verified empty STORE local records.
	EmptyZIP64Entries int
	EmptyEntryNames   []string
}

// Reader retains archive/zip's entry readers, decompression and CRC checking.
type Reader struct {
	*zip.Reader
	Recovery RecoveryInfo
}

// ReadCloser owns the source file opened by OpenReader.
type ReadCloser struct {
	Reader
	file *os.File
}

func (r *ReadCloser) Close() error { return r.file.Close() }

func OpenReader(name string) (*ReadCloser, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	stat, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	r, err := NewReader(f, stat.Size())
	if err != nil && r == nil {
		f.Close()
		return nil, err
	}
	return &ReadCloser{Reader: *r, file: f}, err
}

// NewReader first uses the standard reader. Only ErrFormat permits a retry,
// and only a fully validated ordinary central directory can be sanitized.
// Required ZIP64 values remain strict, apart from missing sizes for independently
// verified empty STORE entries. Nonempty sizes and offsets are never guessed.
func NewReader(source io.ReaderAt, size int64) (*Reader, error) {
	r, err := zip.NewReader(source, size)
	if err != nil && !errors.Is(err, zip.ErrFormat) {
		if r == nil {
			return nil, err
		}
		return &Reader{Reader: r}, err
	}
	view, recovery, inspectErr := inspectDirectory(source, size)
	if err == nil {
		if inspectErr != nil {
			recovery = RecoveryInfo{}
		} else if recovery.MalformedZIP64Entries > 0 && (recovery.EmptyZIP64Entries > 0 || len(r.File) != view.entries || r.Comment != view.comment) {
			// A missing tag can pass ZIP opening but leave sentinel sizes for
			// File.Open. A comment decoy can also look like an empty directory.
			// The same independently validated view handles both cases.
			if recovered, retryErr := zip.NewReader(view, size); retryErr == nil || recovered != nil {
				return &Reader{Reader: recovered, Recovery: recovery}, retryErr
			}
			return &Reader{Reader: r}, nil
		}
		return &Reader{Reader: r, Recovery: recovery}, nil
	}
	if inspectErr != nil || recovery.MalformedZIP64Entries == 0 {
		return nil, err
	}
	r, retryErr := zip.NewReader(view, size)
	if retryErr != nil && r == nil {
		return nil, err
	}
	return &Reader{Reader: r, Recovery: recovery}, retryErr
}

const (
	maxDirectoryBytes    = 64 << 20
	maxInspectionBytes   = 128 << 20
	maxDirectoryEntries  = 200_000
	maxOverlayPatches    = 200_000
	maxEvidenceNames     = 64
	maxEvidenceNameBytes = 512
	maxEOCDCandidates    = 32
)

type bytePatch struct {
	offset int64
	value  [8]byte
	size   uint8
}

type overlayReaderAt struct {
	source  io.ReaderAt
	patches []bytePatch
	entries int
	comment string
}

func (r *overlayReaderAt) ReadAt(p []byte, offset int64) (int, error) {
	n, err := r.source.ReadAt(p, offset)
	end := offset + int64(n)
	first := sort.Search(len(r.patches), func(i int) bool {
		return r.patches[i].offset+int64(r.patches[i].size) > offset
	})
	for _, patch := range r.patches[first:] {
		if patch.offset >= end {
			break
		}
		for j := int64(0); j < int64(patch.size); j++ {
			pos := patch.offset + j
			if pos >= offset && pos < end {
				p[pos-offset] = patch.value[j]
			}
		}
	}
	return n, err
}

type inspectionReader struct {
	source    io.ReaderAt
	remaining int64
}

func (r *inspectionReader) readAt(p []byte, offset int64) error {
	if int64(len(p)) > r.remaining {
		return zip.ErrFormat
	}
	r.remaining -= int64(len(p))
	n, err := r.source.ReadAt(p, offset)
	if n == len(p) {
		return nil
	}
	if err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

// EOCD is at most 65,557 bytes from EOF. Requiring its comment to finish at
// EOF and its directory to finish at EOCD avoids signatures planted in data.
// True ZIP64 EOCDs, split archives and prefixed ZIP offsets stay on the strict
// path; this narrowly scoped recovery does not reinterpret those formats.
func inspectDirectory(source io.ReaderAt, size int64) (*overlayReaderAt, RecoveryInfo, error) {
	if size < 22 {
		return nil, RecoveryInfo{}, zip.ErrFormat
	}
	reader := inspectionReader{source: source, remaining: maxInspectionBytes}
	tailSize := min(size, int64(22+65535))
	tail := make([]byte, int(tailSize))
	if err := reader.readAt(tail, size-tailSize); err != nil {
		return nil, RecoveryInfo{}, err
	}
	candidates := 0
	for pos := len(tail) - 22; pos >= 0; pos-- {
		if binary.LittleEndian.Uint32(tail[pos:]) != 0x06054b50 {
			continue
		}
		header := tail[pos : pos+22]
		if pos+22+int(binary.LittleEndian.Uint16(header[20:])) != len(tail) ||
			binary.LittleEndian.Uint16(header[4:]) != 0 || binary.LittleEndian.Uint16(header[6:]) != 0 {
			continue
		}
		count := int(binary.LittleEndian.Uint16(header[10:]))
		if count == 0xffff || count != int(binary.LittleEndian.Uint16(header[8:])) || count > maxDirectoryEntries {
			continue
		}
		length := int64(binary.LittleEndian.Uint32(header[12:]))
		offset := int64(binary.LittleEndian.Uint32(header[16:]))
		eocdOffset := size - tailSize + int64(pos)
		if length == 0xffffffff || offset == 0xffffffff || length > maxDirectoryBytes ||
			offset+length != eocdOffset || int64(count)*46 > length {
			continue
		}
		candidates++
		if candidates > maxEOCDCandidates {
			break
		}
		patches, info, err := inspectEntries(&reader, offset, length, count)
		if err != nil {
			continue
		}
		// archive/zip considers the last signature even if its claimed comment
		// does not reach EOF. Hide those signatures only in the virtual comment.
		for commentPos := pos + 22; commentPos+4 <= len(tail); commentPos++ {
			if binary.LittleEndian.Uint32(tail[commentPos:]) == 0x06054b50 {
				patches = append(patches, bytePatch{offset: size - tailSize + int64(commentPos), size: 1})
			}
		}
		if len(patches) > maxOverlayPatches {
			return nil, RecoveryInfo{}, zip.ErrFormat
		}
		sort.Slice(patches, func(i, j int) bool { return patches[i].offset < patches[j].offset })
		return &overlayReaderAt{source: source, patches: patches, entries: count, comment: string(tail[pos+22:])}, info, nil
	}
	return nil, RecoveryInfo{}, zip.ErrFormat
}

func inspectEntries(reader *inspectionReader, offset, length int64, count int) ([]bytePatch, RecoveryInfo, error) {
	var patches []bytePatch
	var info RecoveryInfo
	localOffsets := make(map[uint64]bool, count)
	var emptyBoundaries []uint64
	end, cursor := offset+length, offset
	var header [46]byte
	extra := make([]byte, 65535)
	for i := 0; i < count; i++ {
		if end-cursor < int64(len(header)) {
			return nil, RecoveryInfo{}, zip.ErrFormat
		}
		if err := reader.readAt(header[:], cursor); err != nil {
			return nil, RecoveryInfo{}, err
		}
		if binary.LittleEndian.Uint32(header[:]) != 0x02014b50 || binary.LittleEndian.Uint16(header[34:]) != 0 {
			return nil, RecoveryInfo{}, zip.ErrFormat
		}
		nameLen := int(binary.LittleEndian.Uint16(header[28:]))
		extraLen := int(binary.LittleEndian.Uint16(header[30:]))
		commentLen := int(binary.LittleEndian.Uint16(header[32:]))
		recordLen := int64(46 + nameLen + extraLen + commentLen)
		if recordLen > end-cursor {
			return nil, RecoveryInfo{}, zip.ErrFormat
		}
		fields := extra[:extraLen]
		if err := reader.readAt(fields, cursor+46+int64(nameLen)); err != nil {
			return nil, RecoveryInfo{}, err
		}
		csize := uint64(binary.LittleEndian.Uint32(header[20:]))
		usize := uint64(binary.LittleEndian.Uint32(header[24:]))
		localOffset := uint64(binary.LittleEndian.Uint32(header[42:]))
		needsZIP64 := csize == 0xffffffff || usize == 0xffffffff || localOffset == 0xffffffff
		emptyRecovered := false
		if needsZIP64 {
			var complete bool
			csize, usize, localOffset, complete = requiredZIP64Values(fields, csize, usize, localOffset)
			if !complete {
				// A later ZIP64 tag may carry explicit required values. Never
				// replace that ambiguity with an empty-record interpretation.
				if duplicateZIP64Fields(fields) {
					return nil, RecoveryInfo{}, zip.ErrFormat
				}
				if (csize != 0xffffffff && csize != 0) || (usize != 0xffffffff && usize != 0) {
					return nil, RecoveryInfo{}, zip.ErrFormat
				}
				if err := verifyEmptyZIP64(reader, header[:], cursor, offset); err != nil {
					return nil, RecoveryInfo{}, err
				}
				emptyRecovered = true
				csize, usize = 0, 0
				patches = append(patches, bytePatch{offset: cursor + 20, size: 8})
			}
		}
		malformed := false
		for p := 0; p+4 <= len(fields); {
			tag := binary.LittleEndian.Uint16(fields[p:])
			n := int(binary.LittleEndian.Uint16(fields[p+2:]))
			available := len(fields) - p - 4
			if tag == 1 && (!needsZIP64 || emptyRecovered) && (n > available || n > 28 || n%4 != 0) {
				malformed = true
				patches = append(patches, bytePatch{offset: cursor + 46 + int64(nameLen+p), value: [8]byte{0xff, 0xff}, size: 2})
				if len(patches) > maxOverlayPatches {
					return nil, RecoveryInfo{}, zip.ErrFormat
				}
			}
			if n > available {
				break
			}
			p += 4 + n
		}
		// Validate payload ranges without trusting the uncompressed size or
		// allocating entry data. The usual entry reader still verifies CRCs.
		if localOffset >= uint64(offset) || csize > uint64(offset)-localOffset {
			return nil, RecoveryInfo{}, zip.ErrFormat
		}
		localOffsets[localOffset] = true
		if emptyRecovered {
			var local [30]byte
			if err := reader.readAt(local[:], int64(localOffset)); err != nil {
				return nil, RecoveryInfo{}, err
			}
			dataOffset := localOffset + 30 + uint64(binary.LittleEndian.Uint16(local[26:])) + uint64(binary.LittleEndian.Uint16(local[28:]))
			if dataOffset > uint64(offset) {
				return nil, RecoveryInfo{}, zip.ErrFormat
			}
			info.EmptyZIP64Entries++
			emptyBoundaries = append(emptyBoundaries, dataOffset)
			if len(info.EmptyEntryNames) < maxEvidenceNames {
				name := make([]byte, min(nameLen, maxEvidenceNameBytes))
				if err := reader.readAt(name, cursor+46); err != nil {
					return nil, RecoveryInfo{}, err
				}
				info.EmptyEntryNames = append(info.EmptyEntryNames, string(name))
			}
		}
		if malformed || emptyRecovered {
			info.MalformedZIP64Entries++
			if len(info.EntryNames) < maxEvidenceNames {
				name := make([]byte, min(nameLen, maxEvidenceNameBytes))
				if err := reader.readAt(name, cursor+46); err != nil {
					return nil, RecoveryInfo{}, err
				}
				info.EntryNames = append(info.EntryNames, string(name))
			}
		}
		cursor += recordLen
	}
	if cursor != end {
		return nil, RecoveryInfo{}, zip.ErrFormat
	}
	// An empty recovered record must end exactly at another independently
	// indexed local header or the central directory, leaving no hidden payload.
	for _, boundary := range emptyBoundaries {
		if boundary != uint64(offset) && !localOffsets[boundary] {
			return nil, RecoveryInfo{}, zip.ErrFormat
		}
		if boundary != uint64(offset) {
			var signature [4]byte
			if err := reader.readAt(signature[:], int64(boundary)); err != nil {
				return nil, RecoveryInfo{}, err
			}
			if binary.LittleEndian.Uint32(signature[:]) != 0x04034b50 {
				return nil, RecoveryInfo{}, zip.ErrFormat
			}
		}
	}
	return patches, info, nil
}

func duplicateZIP64Fields(extra []byte) bool {
	seen := false
	for len(extra) >= 4 {
		tag := binary.LittleEndian.Uint16(extra)
		n := int(binary.LittleEndian.Uint16(extra[2:]))
		if tag == 1 {
			if seen {
				return true
			}
			seen = true
		}
		if n > len(extra)-4 {
			break
		}
		extra = extra[4+n:]
	}
	return false
}

func requiredZIP64Values(extra []byte, csize, usize, offset uint64) (uint64, uint64, uint64, bool) {
	for len(extra) >= 4 {
		tag := binary.LittleEndian.Uint16(extra)
		n := int(binary.LittleEndian.Uint16(extra[2:]))
		if n > len(extra)-4 {
			break
		}
		values := extra[4 : 4+n]
		if tag == 1 {
			for _, value := range []*uint64{&usize, &csize, &offset} {
				if *value == 0xffffffff {
					if len(values) < 8 {
						return csize, usize, offset, false
					}
					*value = binary.LittleEndian.Uint64(values)
					values = values[8:]
				}
			}
			return csize, usize, offset, true
		}
		extra = extra[4+n:]
	}
	return csize, usize, offset, false
}

// The only repaired required values are two absent size words for a proven
// empty unencrypted STORE entry. Descriptor-based, nonempty, mismatched or
// otherwise ambiguous records remain errors, including absent ZIP64 offsets.
func verifyEmptyZIP64(reader *inspectionReader, central []byte, centralOffset, directoryOffset int64) error {
	if binary.LittleEndian.Uint32(central[20:]) != 0xffffffff ||
		binary.LittleEndian.Uint32(central[24:]) != 0xffffffff ||
		binary.LittleEndian.Uint16(central[10:]) != zip.Store ||
		binary.LittleEndian.Uint16(central[8:]) & ^uint16(0x800) != 0 ||
		binary.LittleEndian.Uint32(central[16:]) != 0 {
		return zip.ErrFormat
	}
	localOffset := int64(binary.LittleEndian.Uint32(central[42:]))
	if localOffset >= directoryOffset || directoryOffset-localOffset < 30 {
		return zip.ErrFormat
	}
	var local [30]byte
	if err := reader.readAt(local[:], localOffset); err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(local[:]) != 0x04034b50 ||
		binary.LittleEndian.Uint16(local[6:]) != binary.LittleEndian.Uint16(central[8:]) ||
		binary.LittleEndian.Uint16(local[8:]) != zip.Store ||
		binary.LittleEndian.Uint32(local[14:]) != 0 ||
		binary.LittleEndian.Uint32(local[18:]) != 0 || binary.LittleEndian.Uint32(local[22:]) != 0 {
		return zip.ErrFormat
	}
	nameLen := int(binary.LittleEndian.Uint16(central[28:]))
	if int(binary.LittleEndian.Uint16(local[26:])) != nameLen {
		return zip.ErrFormat
	}
	centralName, localName := make([]byte, nameLen), make([]byte, nameLen)
	if err := reader.readAt(centralName, centralOffset+46); err != nil {
		return err
	}
	if err := reader.readAt(localName, localOffset+30); err != nil {
		return err
	}
	if !bytes.Equal(centralName, localName) {
		return zip.ErrFormat
	}
	return nil
}
