package apkloader

import (
	"bytes"
	"crypto/x509"
	"debug/elf"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"sort"
)

const (
	nativeSectionAuditBytes      = 16 << 20
	nativeSectionAuditPerSection = 8 << 20
	nativeSectionAuditFindings   = 8
	nativeSectionWindow          = 4096
	nativeSectionStride          = 2048
	nativeSectionEntropy         = 7.7
)

// scanNativeELFSections borrows section/window measurements from the Rust
// scanner, without treating entropy as proof of packing or malicious content.
// It inspects bounded raw file slices; compressed, nonallocated and NOBITS
// sections are outside this audit. Embedded images are inventoried only in
// data sections and must have a coherent ELF header and loadable code segment.
func scanNativeELFSections(rep *NativeScanReport, f *elf.File, data []byte) {
	if rep == nil || f == nil {
		return
	}
	sectionCount := len(f.Sections)
	limited := sectionCount > 4096
	if sectionCount > 4096 {
		sectionCount = 4096
	}
	sections := make([]*elf.Section, 0, sectionCount)
	for _, sec := range f.Sections[:sectionCount] {
		if sec != nil && sec.Type == elf.SHT_PROGBITS && sec.Flags&elf.SHF_ALLOC != 0 &&
			sec.Flags&elf.SHF_COMPRESSED == 0 && sec.Size >= 52 {
			sections = append(sections, sec)
		}
	}
	sort.SliceStable(sections, func(i, j int) bool {
		if sections[i].Offset != sections[j].Offset {
			return sections[i].Offset < sections[j].Offset
		}
		return sections[i].Size > sections[j].Size
	})
	remaining, emitted, candidates := nativeSectionAuditBytes, 0, 0
	var coveredEnd uint64
	seenImages := make(map[uint64]bool)
	appendFinding := func(finding NativeFinding) bool {
		// Reserve one slot for a coverage note when work/output is capped.
		if emitted >= nativeSectionAuditFindings-1 {
			limited = true
			return false
		}
		rep.Findings = append(rep.Findings, finding)
		emitted++
		return true
	}
	for _, sec := range sections {
		if sec.Offset > uint64(len(data)) || sec.Size > uint64(len(data))-sec.Offset {
			limited = true
			continue
		}
		end := sec.Offset + sec.Size
		start := max(sec.Offset, coveredEnd)
		if start >= end { // aliasing section headers do not duplicate work/findings
			continue
		}
		coveredEnd = end
		if remaining == 0 || emitted >= nativeSectionAuditFindings-1 {
			limited = true
			break
		}
		length := end - start
		if length > uint64(remaining) {
			length = uint64(remaining)
		}
		if length > nativeSectionAuditPerSection {
			length = nativeSectionAuditPerSection
		}
		if length != end-start {
			limited = true
		}
		body := data[start : start+length]
		remaining -= len(body)
		if nativeSectionCertificateOnly(body) {
			continue
		}
		if len(body) >= nativeSectionWindow {
			sectionEntropy := shannonEntropy(body)
			regions, truncated := nativeSectionEntropyRegions(body, nativeSectionAuditFindings-1-emitted)
			limited = limited || truncated
			for _, region := range regions {
				offset := start + uint64(region.start)
				finding := mkFinding("elf-section-entropy-measurement", "inventory", "info",
					"ELF section entropy measurement",
					"A section region has high Shannon entropy. This measurement alone does not establish packing, encryption, an executable payload or malicious behavior.")
				finding.FileOffset = &offset
				finding.Evidence = fmt.Sprintf("section=%q; file_offset=0x%x; region_bytes=%d; peak_window_entropy=%.3f/8; window_bytes=%d; stride_bytes=%d; audited_section_entropy=%.3f/8; audited_bytes=%d; section_bytes=%d", sec.Name, offset, region.end-region.start, region.peak, nativeSectionWindow, nativeSectionStride, sectionEntropy, len(body), sec.Size)
				appendFinding(finding)
			}
		}
		if sec.Flags&elf.SHF_EXECINSTR != 0 {
			continue // magic bytes in executable code/literal pools are not embedded files
		}
		for cursor := 0; cursor+52 <= len(body); {
			match := bytes.Index(body[cursor:], []byte(elf.ELFMAG))
			if match < 0 {
				break
			}
			at := cursor + match
			cursor = at + len(elf.ELFMAG)
			candidates++
			if candidates > 256 {
				limited = true
				break
			}
			extent, arch, valid := nativeEmbeddedLoadableELF(body[at:])
			offset := start + uint64(at)
			if !valid || offset == 0 || seenImages[offset] {
				continue
			}
			finding := mkFinding("elf-embedded-loadable-image", "inventory", "info",
				"Embedded loadable ELF image",
				"An allocated data section contains a structurally validated ELF executable/shared image with file-backed executable load segments. Presence does not establish that the enclosing program loads or executes it.")
			finding.FileOffset = &offset
			finding.Evidence = fmt.Sprintf("section=%q; file_offset=0x%x; validated_load_extent=%d bytes; architecture=%s; ELF/program headers and PT_LOAD file bounds validated", sec.Name, offset, extent, arch)
			if !appendFinding(finding) {
				break
			}
			seenImages[offset] = true
			cursor = at + int(extent)
		}
	}
	if limited {
		rep.Findings = append(rep.Findings, mkFinding("elf-section-audit-limited", "inventory", "info",
			"ELF section audit coverage limit",
			fmt.Sprintf("Section audit has incomplete coverage: at most %d raw bytes, %d bytes per section, 4096 section headers, 256 embedded-image candidates and %d measurements/images are inspected; malformed or truncated section ranges are skipped. Uninspected content is not assessed", nativeSectionAuditBytes, nativeSectionAuditPerSection, nativeSectionAuditFindings-1)))
	}
}

type nativeEntropyRegion struct {
	start, end int
	peak       float64
}

// Overlapping hot windows form one region, so a uniform section produces one
// measurement. The final full window is also inspected when size is unaligned.
func nativeSectionEntropyRegions(body []byte, limit int) ([]nativeEntropyRegion, bool) {
	if len(body) < nativeSectionWindow {
		return nil, false
	}
	var regions []nativeEntropyRegion
	last := len(body) - nativeSectionWindow
	for at := 0; ; {
		entropy := shannonEntropy(body[at : at+nativeSectionWindow])
		if entropy >= nativeSectionEntropy {
			if len(regions) > 0 && at <= regions[len(regions)-1].end {
				r := &regions[len(regions)-1]
				r.end, r.peak = at+nativeSectionWindow, max(r.peak, entropy)
			} else {
				if len(regions) >= limit {
					return regions, true
				}
				regions = append(regions, nativeEntropyRegion{at, at + nativeSectionWindow, entropy})
			}
		}
		if at == last {
			break
		}
		at += nativeSectionStride
		if at > last {
			at = last
		}
	}
	return regions, false
}

// Certificate-only DER/PEM data is ordinary trust material. Bound parsing and
// require successful X.509 parsing instead of suppressing by section name.
func nativeSectionCertificateOnly(body []byte) bool {
	if len(body) > 1<<20 {
		return false
	}
	body = bytes.TrimLeft(body, "\x00 \t\r\n")
	if len(body) == 0 {
		return false
	}
	if bytes.HasPrefix(body, []byte("-----BEGIN CERTIFICATE-----")) {
		count := 0
		for len(body) > 0 && count < 64 {
			if !bytes.HasPrefix(body, []byte("-----BEGIN CERTIFICATE-----")) {
				return false
			}
			block, rest := pem.Decode(body)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return false
			}
			if _, err := x509.ParseCertificate(block.Bytes); err != nil {
				return false
			}
			body, count = bytes.Trim(rest, "\x00 \t\r\n"), count+1
		}
		return len(body) == 0 && count > 0
	}
	if body[0] != 0x30 {
		return false
	}
	count := 0
	for len(body) > 0 && count < 64 {
		var object asn1.RawValue
		rest, err := asn1.Unmarshal(body, &object)
		if err != nil {
			return false
		}
		if _, err := x509.ParseCertificate(object.FullBytes); err != nil {
			return false
		}
		body, count = bytes.TrimLeft(rest, "\x00 \t\r\n"), count+1
	}
	return len(body) == 0 && count > 0
}

// nativeEmbeddedLoadableELF validates only bounded header/load structure. It
// deliberately rejects ET_REL debug objects, magic-only strings and images
// without file-backed code. No decompression or recursive loading occurs.
func nativeEmbeddedLoadableELF(body []byte) (uint64, string, bool) {
	if len(body) < 52 || !bytes.HasPrefix(body, []byte(elf.ELFMAG)) || body[6] != 1 {
		return 0, "", false
	}
	var order binary.ByteOrder
	switch elf.Data(body[5]) {
	case elf.ELFDATA2LSB:
		order = binary.LittleEndian
	case elf.ELFDATA2MSB:
		order = binary.BigEndian
	default:
		return 0, "", false
	}
	typ := elf.Type(order.Uint16(body[16:]))
	if (typ != elf.ET_EXEC && typ != elf.ET_DYN) || order.Uint32(body[20:]) != 1 || order.Uint16(body[18:]) == 0 {
		return 0, "", false
	}
	var entry, phoff uint64
	var ehsize, entsize, count uint16
	switch elf.Class(body[4]) {
	case elf.ELFCLASS32:
		entry, phoff = uint64(order.Uint32(body[24:])), uint64(order.Uint32(body[28:]))
		ehsize, entsize, count = order.Uint16(body[40:]), order.Uint16(body[42:]), order.Uint16(body[44:])
		if ehsize != 52 || entsize != 32 {
			return 0, "", false
		}
	case elf.ELFCLASS64:
		if len(body) < 64 {
			return 0, "", false
		}
		entry, phoff = order.Uint64(body[24:]), order.Uint64(body[32:])
		ehsize, entsize, count = order.Uint16(body[52:]), order.Uint16(body[54:]), order.Uint16(body[56:])
		if ehsize != 64 || entsize != 56 {
			return 0, "", false
		}
	default:
		return 0, "", false
	}
	if count == 0 || count > 128 || phoff < uint64(ehsize) || phoff > 65536 || phoff > uint64(len(body)) || uint64(count)*uint64(entsize) > uint64(len(body))-phoff {
		return 0, "", false
	}
	extent := phoff + uint64(count)*uint64(entsize)
	headerLoaded, executable, entryMapped := false, false, entry == 0
	for i := uint64(0); i < uint64(count); i++ {
		p := body[phoff+i*uint64(entsize):]
		if elf.ProgType(order.Uint32(p)) != elf.PT_LOAD {
			continue
		}
		var offset, address, fileSize, memorySize, alignment uint64
		var flags elf.ProgFlag
		if body[4] == byte(elf.ELFCLASS32) {
			offset, address = uint64(order.Uint32(p[4:])), uint64(order.Uint32(p[8:]))
			fileSize, memorySize = uint64(order.Uint32(p[16:])), uint64(order.Uint32(p[20:]))
			flags, alignment = elf.ProgFlag(order.Uint32(p[24:])), uint64(order.Uint32(p[28:]))
		} else {
			flags, offset, address = elf.ProgFlag(order.Uint32(p[4:])), order.Uint64(p[8:]), order.Uint64(p[16:])
			fileSize, memorySize, alignment = order.Uint64(p[32:]), order.Uint64(p[40:]), order.Uint64(p[48:])
		}
		if fileSize > memorySize || offset > uint64(len(body)) || fileSize > uint64(len(body))-offset || memorySize > ^uint64(0)-address ||
			(alignment > 1 && (alignment&(alignment-1) != 0 || offset%alignment != address%alignment)) {
			return 0, "", false
		}
		extent = max(extent, offset+fileSize)
		headerLoaded = headerLoaded || offset == 0 && fileSize >= uint64(ehsize)
		if flags&elf.PF_X != 0 && fileSize > 0 {
			executable = true
			pc := entry
			if elf.Machine(order.Uint16(body[18:])) == elf.EM_ARM {
				pc &^= 1
			}
			entryMapped = entryMapped || pc >= address && pc-address < fileSize
		}
	}
	return extent, elfArch(elf.Machine(order.Uint16(body[18:]))), headerLoaded && executable && entryMapped
}
