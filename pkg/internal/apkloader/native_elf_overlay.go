package apkloader

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"math"
)

const nativeOverlayEntropyBytes = 8 << 20

// scanNativeELFTrailingOverlay inspects bytes beyond every declared file-backed
// ELF structure. It validates the original headers rather than relying on the
// possibly recovered section view returned by openNativeELF.
func scanNativeELFTrailingOverlay(rep *NativeScanReport, f *elf.File, data []byte) {
	if rep == nil || f == nil || f.Type != elf.ET_DYN {
		return
	}
	end, valid := nativeELFFileExtent(data)
	if !valid || uint64(len(data))-end <= 64<<10 {
		return
	}
	entropy, measured := nativeELFOverlayEntropy(data[end:])
	if entropy <= 7.5 {
		return
	}
	finding := mkFinding("elf_trailing_overlay", "capability", "medium",
		"High-entropy ELF trailing overlay",
		"More than 64 KiB of high-entropy data follows all declared file-backed ELF structures. This may contain appended packed or encrypted data; an executable payload, decryption, loading and malicious behavior are not established.")
	finding.FileOffset = &end
	finding.Evidence = fmt.Sprintf("file_offset=0x%x; structural_end=0x%x; overlay_bytes=%d; entropy=%.3f/8; measured_bytes=%d; overlay_coverage=%s; boundary includes ELF header, program/section header tables and all nonempty file-backed segment/section ranges", end, end, uint64(len(data))-end, entropy, measured, "complete")
	if measured != len(data)-int(end) {
		finding.Evidence = fmt.Sprintf("file_offset=0x%x; structural_end=0x%x; overlay_bytes=%d; sampled_entropy=%.3f/8; measured_bytes=%d; overlay_coverage=distributed 64-KiB samples (incomplete); boundary includes ELF header, program/section header tables and all nonempty file-backed segment/section ranges", end, end, uint64(len(data))-end, entropy, measured)
	}
	rep.Findings = append(rep.Findings, finding)
}

// nativeELFFileExtent rejects malformed/truncated ranges instead of treating
// missing metadata as an overlay. NOBITS, NULL and empty ranges consume no file
// bytes; in particular the size of .bss must never hide a real appended tail.
func nativeELFFileExtent(data []byte) (uint64, bool) {
	if len(data) < 52 || !bytes.HasPrefix(data, []byte(elf.ELFMAG)) || data[6] != byte(elf.EV_CURRENT) {
		return 0, false
	}
	var order binary.ByteOrder
	switch elf.Data(data[5]) {
	case elf.ELFDATA2LSB:
		order = binary.LittleEndian
	case elf.ELFDATA2MSB:
		order = binary.BigEndian
	default:
		return 0, false
	}
	var headerSize, phSize, shSize, phoff, shoff, ehsize, phentsize, phnum, shentsize, shnum, shstr uint64
	switch elf.Class(data[4]) {
	case elf.ELFCLASS32:
		headerSize, phSize, shSize = 52, 32, 40
		phoff, shoff = uint64(order.Uint32(data[28:])), uint64(order.Uint32(data[32:]))
		ehsize, phentsize, phnum = uint64(order.Uint16(data[40:])), uint64(order.Uint16(data[42:])), uint64(order.Uint16(data[44:]))
		shentsize, shnum, shstr = uint64(order.Uint16(data[46:])), uint64(order.Uint16(data[48:])), uint64(order.Uint16(data[50:]))
	case elf.ELFCLASS64:
		if len(data) < 64 {
			return 0, false
		}
		headerSize, phSize, shSize = 64, 56, 64
		phoff, shoff = order.Uint64(data[32:]), order.Uint64(data[40:])
		ehsize, phentsize, phnum = uint64(order.Uint16(data[52:])), uint64(order.Uint16(data[54:])), uint64(order.Uint16(data[56:]))
		shentsize, shnum, shstr = uint64(order.Uint16(data[58:])), uint64(order.Uint16(data[60:])), uint64(order.Uint16(data[62:]))
	default:
		return 0, false
	}
	if order.Uint32(data[20:]) != uint32(elf.EV_CURRENT) || ehsize < headerSize || ehsize > uint64(len(data)) {
		return 0, false
	}
	end, length := ehsize, uint64(len(data))
	include := func(offset, size uint64) bool {
		if size == 0 {
			return true
		}
		if offset > length || size > length-offset {
			return false
		}
		end = max(end, offset+size)
		return true
	}
	if shoff == 0 {
		if shnum != 0 || shstr != 0 || phnum == 0xffff {
			return 0, false
		}
	} else {
		if shentsize < shSize || !include(shoff, shentsize) {
			return 0, false
		}
		zero := data[shoff:]
		if elf.SectionType(order.Uint32(zero[4:])) != elf.SHT_NULL {
			return 0, false
		}
		// Extended numbering resides in section zero, whose size/link/info
		// fields are metadata rather than a file-backed section range.
		if headerSize == 64 {
			if shnum == 0 {
				shnum = order.Uint64(zero[32:])
			}
			if phnum == 0xffff {
				phnum = uint64(order.Uint32(zero[44:]))
			}
			if shstr == 0xffff {
				shstr = uint64(order.Uint32(zero[40:]))
			}
		} else {
			if shnum == 0 {
				shnum = uint64(order.Uint32(zero[20:]))
			}
			if phnum == 0xffff {
				phnum = uint64(order.Uint32(zero[28:]))
			}
			if shstr == 0xffff {
				shstr = uint64(order.Uint32(zero[24:]))
			}
		}
		if shnum == 0 || shnum > 1<<20 || shstr >= shnum || shnum > (length-shoff)/shentsize || !include(shoff, shnum*shentsize) {
			return 0, false
		}
	}
	if phnum > 0 {
		if phnum > 1<<20 || phoff == 0 || phentsize < phSize || phoff > length || phnum > (length-phoff)/phentsize || !include(phoff, phnum*phentsize) {
			return 0, false
		}
	}
	for i := uint64(0); i < phnum; i++ {
		entry := data[phoff+i*phentsize:]
		var offset, size, memsize uint64
		if headerSize == 64 {
			offset, size, memsize = order.Uint64(entry[8:]), order.Uint64(entry[32:]), order.Uint64(entry[40:])
		} else {
			offset, size, memsize = uint64(order.Uint32(entry[4:])), uint64(order.Uint32(entry[16:])), uint64(order.Uint32(entry[20:]))
		}
		if elf.ProgType(order.Uint32(entry)) == elf.PT_LOAD && size > memsize || !include(offset, size) {
			return 0, false
		}
	}
	for i := uint64(1); i < shnum; i++ {
		entry := data[shoff+i*shentsize:]
		typ := elf.SectionType(order.Uint32(entry[4:]))
		if typ == elf.SHT_NULL || typ == elf.SHT_NOBITS {
			continue
		}
		var offset, size uint64
		if headerSize == 64 {
			offset, size = order.Uint64(entry[24:]), order.Uint64(entry[32:])
		} else {
			offset, size = uint64(order.Uint32(entry[16:])), uint64(order.Uint32(entry[20:]))
		}
		if !include(offset, size) {
			return 0, false
		}
	}
	return end, true
}

// Large tails use evenly distributed windows, with a fixed byte budget. The
// caller discloses partial coverage and labels the result as sampled entropy.
func nativeELFOverlayEntropy(body []byte) (float64, int) {
	if len(body) <= nativeOverlayEntropyBytes {
		return shannonEntropy(body), len(body)
	}
	const window = 64 << 10
	const count = nativeOverlayEntropyBytes / window
	var frequencies [256]uint64
	last := len(body) - window
	for i := 0; i < count; i++ {
		at := last/(count-1)*i + last%(count-1)*i/(count-1)
		for _, value := range body[at : at+window] {
			frequencies[value]++
		}
	}
	entropy := 0.0
	for _, frequency := range frequencies {
		if frequency > 0 {
			p := float64(frequency) / nativeOverlayEntropyBytes
			entropy -= p * math.Log2(p)
		}
	}
	return entropy, nativeOverlayEntropyBytes
}
