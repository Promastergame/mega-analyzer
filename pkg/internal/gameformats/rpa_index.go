package gameformats

import (
	"bytes"
	"compress/zlib"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// RPAEntry is one file listed in an RPA archive index.
type RPAEntry struct {
	Name   string
	Offset uint64 // absolute offset in the .rpa file (key XOR decoded)
	Size   uint64 // stored size in bytes (key XOR decoded)
	Prefix string // short data prefix recorded in the index (may be empty)
}

// RPAIndex is the decoded table of contents of one .rpa archive.
type RPAIndex struct {
	Info       RPAInfo
	Entries    []RPAEntry
	ByExt      map[string]int // inner-file counts by extension (lowercase, no dot)
	TotalFiles int            // distinct names in the index
	BadEntries int            // entries whose offset/size fell outside the file
}

const maxRPAIndexBytes = 64 << 20

// ParseRPAIndex decodes the index of an in-memory .rpa blob.
// The index lives at the header offset, is zlib-compressed, and is a
// pickle of {name: [(offset^key, size^key, prefix), ...]}. It is read
// with the bounded data-only pickle subset parser — never executed.
func ParseRPAIndex(data []byte) (RPAIndex, bool) {
	info, ok := ParseRPAHeader(data)
	if !ok || info.IndexOffset == 0 || info.IndexOffset >= uint64(len(data)) {
		return RPAIndex{}, false
	}
	return parseIndexBlob(data[info.IndexOffset:], info, uint64(len(data)))
}

// RPAIndexFromFile is ParseRPAIndex for a path: reads the header, seeks
// to the index, and reads only the (bounded) index trailer.
func RPAIndexFromFile(path string) (RPAIndex, bool) {
	f, err := os.Open(path) //nolint:gosec // caller's target artifact
	if err != nil {
		return RPAIndex{}, false
	}
	defer f.Close()
	head := make([]byte, 4096)
	n, _ := readHead(f, head)
	info, ok := ParseRPAHeader(head[:n])
	if !ok || info.IndexOffset == 0 {
		return RPAIndex{}, false
	}
	st, err := f.Stat()
	if err != nil || info.IndexOffset >= uint64(st.Size()) {
		return RPAIndex{}, false
	}
	blob, err := io.ReadAll(io.LimitReader(
		io.NewSectionReader(f, int64(info.IndexOffset), st.Size()-int64(info.IndexOffset)),
		maxRPAIndexBytes))
	if err != nil {
		return RPAIndex{}, false
	}
	return parseIndexBlob(blob, info, uint64(st.Size()))
}

func parseIndexBlob(blob []byte, info RPAInfo, totalSize uint64) (RPAIndex, bool) {
	plain := blob
	if zr, err := zlib.NewReader(bytes.NewReader(blob)); err == nil {
		decompressed, err := io.ReadAll(io.LimitReader(zr, maxRPAIndexBytes+1))
		_ = zr.Close()
		if err == nil && len(decompressed) <= maxRPAIndexBytes {
			plain = decompressed
		}
	}
	root, err := parsePickleSubset(plain)
	if err != nil {
		return RPAIndex{}, false
	}
	dict, ok := root.(map[any]any)
	if !ok {
		return RPAIndex{}, false
	}
	out := RPAIndex{Info: info, ByExt: map[string]int{}}
	names := make([]string, 0, len(dict))
	for k := range dict {
		if s, ok := k.(string); ok {
			names = append(names, s)
		}
	}
	sort.Strings(names)
	out.TotalFiles = len(names)
	for _, name := range names {
		ext := strings.ToLower(filepath.Ext(name))
		out.ByExt[strings.TrimPrefix(ext, ".")]++
		list, ok := dict[name].([]any)
		if !ok {
			continue
		}
		for _, item := range list {
			tup, ok := item.([]any)
			if !ok || len(tup) < 2 {
				out.BadEntries++
				continue
			}
			rawOff, ok1 := tup[0].(int64)
			rawSize, ok2 := tup[1].(int64)
			if !ok1 || !ok2 || rawOff < 0 || rawSize < 0 {
				out.BadEntries++
				continue
			}
			off := uint64(rawOff) ^ uint64(info.Key)
			size := uint64(rawSize) ^ uint64(info.Key)
			if off > totalSize || size > totalSize-off {
				out.BadEntries++
				continue
			}
			prefix := ""
			if len(tup) > 2 {
				if s, ok := tup[2].(string); ok {
					prefix = s
				}
			}
			out.Entries = append(out.Entries, RPAEntry{Name: name, Offset: off, Size: size, Prefix: prefix})
		}
	}
	if len(out.Entries) == 0 && out.TotalFiles == 0 {
		return RPAIndex{}, false
	}
	return out, true
}

// ICNSPreview returns the largest embedded image payload that a browser
// can plausibly render (PNG/JPEG/JPEG-2000), plus its MIME type and the
// OSType it came from. Legacy raw-ARGB entries are colours+alpha masks,
// not standalone pictures, so they are deliberately not returned.
func ICNSPreview(data []byte) (payload []byte, mime, ostype string, ok bool) {
	if len(data) < 8 || string(data[:4]) != "icns" {
		return nil, "", "", false
	}
	total := uint64(uint32(data[4])<<24 | uint32(data[5])<<16 | uint32(data[6])<<8 | uint32(data[7]))
	limit := total
	if limit > uint64(len(data)) {
		limit = uint64(len(data))
	}
	best := 0
	for off := uint64(8); off+8 <= limit; {
		size := uint64(uint32(data[off+4])<<24 | uint32(data[off+5])<<16 | uint32(data[off+6])<<8 | uint32(data[off+7]))
		if size < 8 || off+size > limit {
			break
		}
		body := data[off+8 : off+size]
		m := icnsPayloadMime(body)
		if m != "" && len(body) > best {
			best = len(body)
			payload, mime, ostype, ok = body, m, string(data[off:off+4]), true
		}
		off += size
	}
	return payload, mime, ostype, ok
}

func icnsPayloadMime(b []byte) string {
	switch {
	case len(b) >= 4 && b[0] == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G':
		return "image/png"
	case len(b) >= 3 && b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff:
		return "image/jpeg"
	case len(b) >= 8 && string(b[4:8]) == "jP  ":
		return "image/jp2"
	}
	return ""
}
