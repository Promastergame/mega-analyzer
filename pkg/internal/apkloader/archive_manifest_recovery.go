package apkloader

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"mega-analyzer/pkg/internal/apkloader/axml"
	"sort"
	"strings"
)

// recoverManifestEntry is deliberately restricted to the manifest. Unlike code
// or arbitrary assets, a complete XML document provides independent structural
// validation when a packer lies about ZIP CRC, method, flags or sizes.
func recoverManifestEntry(f *zip.File, raw io.ReaderAt) ([]byte, bool) {
	if raw == nil || !isAPKManifestEntry(f.Name) {
		return nil, false
	}
	off, err := f.DataOffset()
	if err != nil || off < 30 {
		return nil, false
	}
	methods := []uint16{f.Method, zip.Store, zip.Deflate}
	sizes := []uint64{f.CompressedSize64}
	// DataOffset uses the LFH's variable lengths; inspect that same header,
	// without trusting the central directory's compression or size fields.
	start := max(int64(0), off-(30+65535+65535))
	header := make([]byte, off-start)
	if _, err := raw.ReadAt(header, start); err == nil {
		for i := len(header) - 30; i >= 0; i-- {
			if !bytes.Equal(header[i:i+4], []byte{'P', 'K', 3, 4}) {
				continue
			}
			n := int(binary.LittleEndian.Uint16(header[i+26:]))
			x := int(binary.LittleEndian.Uint16(header[i+28:]))
			if i+30+n+x != len(header) || string(header[i+30:i+30+n]) != f.Name {
				continue
			}
			methods = append([]uint16{binary.LittleEndian.Uint16(header[i+8:])}, methods...)
			sizes = append(sizes, uint64(binary.LittleEndian.Uint32(header[i+18:])))
			break
		}
	}
	try := func(comp []byte) ([]byte, bool) {
		seenMethods := make(map[uint16]bool)
		for _, method := range methods {
			if seenMethods[method] {
				continue
			}
			seenMethods[method] = true
			var body []byte
			switch method {
			case zip.Store:
				body = comp
			case zip.Deflate:
				fr := flate.NewReader(bytes.NewReader(comp))
				var readErr error
				body, readErr = io.ReadAll(io.LimitReader(fr, maxXMLBytes+1))
				_ = fr.Close()
				if readErr != nil || len(body) > maxXMLBytes {
					continue
				}
			default:
				continue
			}
			if validRecoveredManifest(body) {
				return body, true
			}
		}
		return nil, false
	}
	seen := make(map[uint64]bool)
	for _, size := range sizes {
		if size == 0 || size > maxXMLBytes || seen[size] {
			continue
		}
		seen[size] = true
		comp := make([]byte, int(size))
		if _, err := raw.ReadAt(comp, off); err == nil {
			if body, ok := try(comp); ok {
				return body, true
			}
		}
	}
	// Deflate has an end-of-stream marker independent of both size fields.
	// Reading through a bounded section also handles LFHs using descriptors.
	fr := flate.NewReader(io.NewSectionReader(raw, off, maxXMLBytes))
	body, err := io.ReadAll(io.LimitReader(fr, maxXMLBytes+1))
	_ = fr.Close()
	if err == nil && len(body) <= maxXMLBytes && validRecoveredManifest(body) {
		return body, true
	}
	// Stored XML has no compression terminator. For binary XML its own outer
	// chunk length is a candidate; plaintext XML ends at the closing root tag.
	var magic [8]byte
	if _, err := raw.ReadAt(magic[:], off); err != nil {
		return nil, false
	}
	if axml.IsBinaryXML(magic[:]) {
		size := binary.LittleEndian.Uint32(magic[4:])
		if size >= 8 && size <= maxXMLBytes {
			body := make([]byte, int(size))
			if _, err := raw.ReadAt(body, off); err == nil && validRecoveredManifest(body) {
				return body, true
			}
		}
		return nil, false
	}
	var captured bytes.Buffer
	d := xml.NewDecoder(io.TeeReader(io.NewSectionReader(raw, off, maxXMLBytes), &captured))
	depth := 0
	for {
		t, err := d.Token()
		if err != nil {
			return nil, false
		}
		switch node := t.(type) {
		case xml.StartElement:
			if depth == 0 && node.Name.Local != "manifest" {
				return nil, false
			}
			depth++
			if depth > 256 {
				return nil, false
			}
		case xml.EndElement:
			depth--
			if depth == 0 {
				body := captured.Bytes()[:d.InputOffset()]
				if validRecoveredManifest(body) {
					return bytes.Clone(body), true
				}
				return nil, false
			}
		}
	}
}

// RecoverManifestEntry exposes the manifest-only structural recovery used by
// the APK extractor to bounded consumers of recovered ZIP containers. It does
// not relax code or asset validation: candidates must decode as one complete
// Android manifest document before they are returned.
func RecoverManifestEntry(f *zip.File, raw io.ReaderAt) ([]byte, bool) {
	return recoverManifestEntry(f, raw)
}

func validRecoveredManifest(data []byte) bool {
	if len(data) == 0 || len(data) > maxXMLBytes {
		return false
	}
	if axml.IsBinaryXML(data) {
		m, err := axml.DecodeTolerant(data)
		return err == nil && m != nil
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	depth, roots := 0, 0
	for {
		t, err := d.Token()
		if err == io.EOF {
			return depth == 0 && roots == 1
		}
		if err != nil {
			return false
		}
		switch node := t.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
				if node.Name.Local != "manifest" || roots > 1 {
					return false
				}
			}
			depth++
			if depth > 256 {
				return false
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && strings.TrimSpace(string(node)) != "" {
				return false
			}
		}
	}
}

func archiveEntryEvidence(names []string) string {
	sort.Strings(names)
	const maxNames = 32
	shown := names
	if len(shown) > maxNames {
		shown = shown[:maxNames]
	}
	quoted := make([]string, len(shown))
	for i, name := range shown {
		quoted[i] = fmt.Sprintf("%q", archiveEvidencePath(name))
	}
	suffix := ""
	if len(names) > len(shown) {
		suffix = fmt.Sprintf(" (+%d more)", len(names)-len(shown))
	}
	return strings.Join(quoted, ", ") + suffix
}
