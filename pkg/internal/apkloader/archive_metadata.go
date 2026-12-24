package apkloader

import (
	"archive/zip"
	"encoding/binary"
	"io"
	"path"
	"strings"
	"unicode/utf8"

	"mega-analyzer/pkg/internal/apkzip"
	"mega-analyzer/pkg/internal/types"
)

// InspectAPKArchive reads the central directory without opening any entries.
func InspectAPKArchive(apkPath string) *types.APKArchiveInfo {
	reader, err := apkzip.OpenReader(apkPath)
	if err != nil {
		return nil
	}
	defer reader.Close()
	return InspectRecoveredAPKEntries(&reader.Reader)
}

// InspectRecoveredAPKEntries retains parser recovery evidence alongside the
// archive inventory, including for APKs recovered from embedded containers.
func InspectRecoveredAPKEntries(reader *apkzip.Reader) *types.APKArchiveInfo {
	info := InspectAPKEntries(reader.File)
	if info != nil {
		info.MalformedZIP64ExtraEntries = reader.Recovery.MalformedZIP64Entries
		info.MalformedZIP64ExtraEntryNames = archiveEvidencePaths(reader.Recovery.EntryNames)
		info.EmptyZIP64Entries = reader.Recovery.EmptyZIP64Entries
		info.EmptyZIP64EntryNames = archiveEvidencePaths(reader.Recovery.EmptyEntryNames)
	}
	return info
}

// InspectAPKEntries shares central-directory inspection with recovered APKs.
func InspectAPKEntries(entries []*zip.File) *types.APKArchiveInfo {
	var out types.APKArchiveInfo
	var first *zip.File
	var hasManifest, hasResourceTable, mixedTimestamps bool
	for _, entry := range entries {
		if entry.FileInfo().IsDir() {
			continue
		}
		out.Files++
		normal := normalizeZipEntryName(entry.Name)
		if strings.HasPrefix(strings.ReplaceAll(entry.Name, "\\", "/"), "/") {
			out.LeadingSlashEntries++
		}
		if entry.Flags&1 != 0 {
			out.EncryptedFlagEntries++
		}
		if strings.HasPrefix(normal, "AndroidManifest.xml/") {
			out.ManifestDescendants++
		}
		if prefix, _, ok := strings.Cut(normal, "/"); ok && isAPKDEXEntry(prefix) {
			out.DEXDescendants++
		}
		if strings.HasPrefix(normal, "resources.arsc/") {
			out.ResourceTableDescendants++
		}
		if strings.HasSuffix(normal, "/AndroidManifest.xml") {
			out.NestedManifestEntries++
		}
		if apkzip.DecoyTarget(entry.Name) != "" {
			out.ShadowedCriticalEntries++
			if len(out.DecoyZIPEntries) < 64 {
				out.DecoyZIPEntries = append(out.DecoyZIPEntries, archiveEvidencePath(entry.Name))
			}
			// Keep layout counters, but don't read decoy DEX headers or
			// attribute their code/content inventory to the installed APK.
			continue
		}
		if isAPKDEXEntry(normal) {
			out.DEXEntries++
			if emptyDEXHeader(entry) {
				out.EmptyDEXEntries++
			}
		}
		if entry.Name == "AndroidManifest.xml" && !hasManifest {
			hasManifest = true
			out.ManifestCompressedBytes = entry.CompressedSize64
			out.ManifestUncompressedBytes = entry.UncompressedSize64
			validateAXMLChunkChain(entry, &out)
		}
		hasResourceTable = hasResourceTable || entry.Name == "resources.arsc"
		if first == nil {
			first = entry
		} else if entry.ModifiedDate != first.ModifiedDate || entry.ModifiedTime != first.ModifiedTime {
			mixedTimestamps = true
		}
		name, resource := strings.CutPrefix(entry.Name, "res/")
		if !resource || name == "" {
			continue
		}
		out.ResourceFiles++
		if ext := path.Ext(name); ext != "" && !strings.ContainsAny(name, "/\\") {
			stem := strings.TrimSuffix(name, ext)
			if ext == ".png" {
				stem = strings.TrimSuffix(stem, ".9")
			}
			length := utf8.RuneCountInString(stem)
			if length == 1 || length == 2 {
				out.ShortFlatResources++
			}
		}
	}
	if !hasManifest {
		return nil
	}
	if !hasResourceTable {
		out.ResourceTableDescendants = 0
	}
	if first != nil && first.ModifiedDate != 0 && !mixedTimestamps {
		out.UniformDOSTimestamp = first.ModTime().Format("2006-01-02 15:04:05")
	}
	return &out
}

// Read only the fixed header. Many empty DEX entries can consume decoder
// budgets; a high multidex count alone is common in large legitimate apps.
func emptyDEXHeader(entry *zip.File) bool {
	reader, err := entry.Open()
	if err != nil {
		return false
	}
	defer reader.Close()
	var header [112]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return false
	}
	magic := string(header[:8])
	switch magic {
	case "dex\n035\x00", "dex\n037\x00", "dex\n038\x00", "dex\n039\x00", "dex\n040\x00":
	default:
		return false
	}
	size := uint64(binary.LittleEndian.Uint32(header[32:36]))
	return size >= 112 && size <= entry.UncompressedSize64 &&
		binary.LittleEndian.Uint32(header[36:40]) == 112 &&
		binary.LittleEndian.Uint32(header[40:44]) == 0x12345678 &&
		binary.LittleEndian.Uint32(header[96:100]) == 0
}

// validateAXMLChunkChain walks the raw compiled manifest's chunk chain and
// records non-standard chunks. Android's ResXMLTree parser silently skips
// unknown chunk types, so packers inject huge chunks of unknown type
// (observed: type 0x9999) — tools that trust declared sizes OOM or
// desynchronize. The walk reads at most 1 MiB of the entry: the injected
// header sits within the real manifest prefix, and the filler body never
// needs to be materialized.
func validateAXMLChunkChain(entry *zip.File, out *types.APKArchiveInfo) {
	out.AXMLChunkValidated = true
	rc, err := entry.Open()
	if err != nil {
		return
	}
	defer rc.Close()
	const capBytes = 1 << 20
	data, err := io.ReadAll(io.LimitReader(rc, capBytes))
	if err != nil || len(data) < 8 {
		return
	}
	if binary.LittleEndian.Uint16(data[0:2]) != 0x0003 { // RES_XML_TYPE — plain-text manifest on disk
		return
	}
	valid := map[uint16]bool{
		0x0001: true, // string pool
		0x0180: true, // resource map
		0x0100: true, // start namespace
		0x0101: true, // end namespace
		0x0102: true, // start element
		0x0103: true, // end element
		0x0104: true, // cdata
	}
	headerSize := int(binary.LittleEndian.Uint16(data[2:4]))
	if headerSize < 8 || headerSize >= len(data) {
		return
	}
	for off := headerSize; off+8 <= len(data); {
		chunkType := binary.LittleEndian.Uint16(data[off:])
		headerLen := int(binary.LittleEndian.Uint16(data[off+2:]))
		chunkSize := int(binary.LittleEndian.Uint32(data[off+4:]))
		if chunkSize < 8 || headerLen < 8 {
			return // malformed chain; nothing more can be said honestly
		}
		// Record every anomaly and keep walking: a real bomb is several
		// chunks, often one tiny unknown header followed by a huge filler
		// chunk (observed: 0x9999@0x3e604 8 bytes, then 0x9999@0x3e60c
		// declaring 56,500,008 bytes). Declared sizes beyond the validated
		// window are still recorded — the header is the evidence.
		if !valid[chunkType] || chunkSize > capBytes || off+chunkSize > len(data) {
			out.AXMLAnomalies = append(out.AXMLAnomalies, types.AXMLChunkAnomaly{
				Offset:     int64(off),
				ChunkType:  chunkType,
				ChunkBytes: int64(chunkSize),
			})
		}
		off += chunkSize
	}
}
