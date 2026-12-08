package apkloader

import (
	"bytes"
	"debug/elf"
	"fmt"
	"regexp"
	"strings"
)

const nativeRATProfileBytes = 32 << 20

var nativeRATAction = regexp.MustCompile(`"action"[ \t\r\n]*:[ \t\r\n]*"(?:bank_entry|keylog)"`)

// scanNativeRATProfile correlates three independent capability groups within
// one ELF. Generic network and terminal APIs, metadata and unlinked dynstr
// names cannot manufacture the profile. Static references are not execution.
func scanNativeRATProfile(rep *NativeScanReport, f *elf.File, data []byte) {
	if rep == nil || f == nil || (f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) {
		return
	}
	markers := make(map[string]NativeContextReference)
	add := func(key, value, section string, offset uint64) {
		if _, exists := markers[key]; !exists {
			markers[key] = NativeContextReference{Kind: "rat_profile_" + key, Section: section,
				Value: value, Offset: offset, CompleteCString: true}
		}
	}
	remaining, limited := nativeRATProfileBytes, false
	for index, sec := range f.Sections {
		if index >= 4096 {
			limited = true
			break
		}
		if sec == nil || sec.Type != elf.SHT_PROGBITS || sec.Flags&elf.SHF_ALLOC == 0 ||
			sec.Flags&(elf.SHF_COMPRESSED|elf.SHF_EXECINSTR|elf.SHF_WRITE) != 0 ||
			!(sec.Name == ".rodata" || strings.HasPrefix(sec.Name, ".rodata.") ||
				sec.Name == ".data.rel.ro" || strings.HasPrefix(sec.Name, ".data.rel.ro.")) {
			continue
		}
		body, valid := nativeRATSectionBytes(sec, data)
		if !valid {
			limited = true
			continue
		}
		if len(body) > remaining {
			body, limited = body[:remaining], true
		}
		remaining -= len(body)
		for start := 0; start < len(body); {
			end := bytes.IndexByte(body[start:], 0)
			if end < 0 {
				break
			}
			end += start
			raw, offset := body[start:end], sec.Offset+uint64(start)
			start = end + 1
			if len(raw) == 0 {
				continue
			}
			if len(raw) > 16<<10 {
				limited = true
				continue
			}
			if !nativeRATPrintable(raw) {
				continue
			}
			value := string(raw)
			// Paths / source metadata containing these words are attribution.
			if value == "term_shell::PtySession" || strings.HasPrefix(value, "term_shell::PtySession::") {
				add("pty_class", value, sec.Name, offset)
			}
			if len(value) > len("ws_link_") && strings.HasPrefix(value, "ws_link_") && nativeRATIdentifier(value) {
				add("websocket", value, sec.Name, offset)
			} else if value == "Sec-WebSocket-Key" || strings.HasPrefix(value, "Sec-WebSocket-Key:") {
				add("websocket", value, sec.Name, offset)
			}
			if nativeRATAction.MatchString(value) {
				add("collection_action", value, sec.Name, offset)
			}
			if value == "ScreenVm" {
				add("screen_vm", value, sec.Name, offset)
			}
			if value == "touchtoggle" || value == "screen|" || value == "swipe_up" || value == "swipe_up_2" {
				add("screen_control", value, sec.Name, offset)
			}
		}
	}
	// Read raw, bounded dynamic tables so symbol names retain exact offsets.
	// Ordinary strings in .dynstr do not count as imported/defined functions.
	limited = nativeRATDynamicSymbols(f, data, func(name string, offset uint64, imported bool) {
		if imported {
			switch name {
			case "grantpt", "unlockpt", "ptsname_r":
				add("pty_"+name, name, ".dynstr", offset)
			}
			return
		}
		if len(name) > len("ws_link_") && strings.HasPrefix(name, "ws_link_") && nativeRATIdentifier(name) {
			add("websocket", name, ".dynstr", offset)
		}
		// Itanium C++ mangling carries component lengths before these names.
		if strings.Contains(name, "10term_shell10PtySession") || strings.HasPrefix(name, "term_shell::PtySession::") {
			add("pty_class", name, ".dynstr", offset)
		}
		if strings.Contains(name, "8ScreenVm") {
			add("screen_vm", name, ".dynstr", offset)
		}
	}) || limited
	ptyKeys := []string{"pty_class"}
	if _, ok := markers["pty_class"]; !ok {
		ptyKeys = nil
		for _, key := range []string{"pty_grantpt", "pty_unlockpt", "pty_ptsname_r"} {
			if _, ok := markers[key]; ok {
				ptyKeys = append(ptyKeys, key)
			}
		}
		if len(ptyKeys) < 2 {
			ptyKeys = nil
		}
	}
	_, transport := markers["websocket"]
	_, action := markers["collection_action"]
	_, screen := markers["screen_vm"]
	_, control := markers["screen_control"]
	if len(ptyKeys) > 0 && transport && (action || screen && control) {
		keys := append(ptyKeys, "websocket")
		if action {
			keys = append(keys, "collection_action")
		} else {
			keys = append(keys, "screen_vm", "screen_control")
		}
		item := mkFinding("c2_rat_profile", "malware", "high", "Native remote-control / collection profile",
			"The same ELF contains PTY shell references, WebSocket transport references and explicit collection actions or screen-control commands. This combination supports a native RAT capability profile for review; static references do not establish execution, a live C2 connection, credential theft or hidden screen control.")
		item.Assessment = "capability"
		var evidence []string
		for _, key := range keys {
			ref := markers[key]
			item.ContextReferences = append(item.ContextReferences, ref)
			evidence = append(evidence, fmt.Sprintf("%s=%q at %s file_offset=0x%x", key, ref.Value, ref.Section, ref.Offset))
		}
		offset := item.ContextReferences[0].Offset
		item.FileOffset = &offset
		item.Evidence = strings.Join(evidence, "; ")
		if limited {
			item.Evidence += "; profile inspection was bounded; see c2_rat_profile_limited"
		}
		rep.Findings = append(rep.Findings, item)
	}
	if limited {
		rep.Findings = append(rep.Findings, mkFinding("c2_rat_profile_limited", "inventory", "info", "Native RAT profile coverage limit",
			"Native RAT profile inspection is incomplete: at most 4096 section headers, 32 MiB of allocated read-only literals, 16 KiB per literal, 8 MiB of dynamic symbols and 16 MiB of dynamic strings are inspected. Malformed, compressed or out-of-file ranges are skipped; absence of the profile is not a clean verdict."))
	}
}

func nativeRATSectionBytes(sec *elf.Section, data []byte) ([]byte, bool) {
	if sec == nil || sec.Flags&elf.SHF_COMPRESSED != 0 || sec.Type == elf.SHT_NOBITS ||
		sec.Offset > uint64(len(data)) || sec.Size > uint64(len(data))-sec.Offset {
		return nil, false
	}
	return data[sec.Offset : sec.Offset+sec.Size], true
}

func nativeRATPrintable(raw []byte) bool {
	for _, b := range raw {
		if (b < 32 && b != '\n' && b != '\r' && b != '\t') || b > 126 {
			return false
		}
	}
	return true
}

func nativeRATIdentifier(value string) bool {
	for _, b := range []byte(value) {
		if b != '_' && !(b >= 'a' && b <= 'z') && !(b >= 'A' && b <= 'Z') && !(b >= '0' && b <= '9') {
			return false
		}
	}
	return true
}

func nativeRATDynamicSymbols(f *elf.File, data []byte, visit func(string, uint64, bool)) bool {
	limited := false
	symbolBudget, nameBudget := uint64(8<<20), uint64(16<<20)
	nameInspectionBudget := uint64(32 << 20)
	for index, sec := range f.Sections {
		if index >= 4096 {
			return true
		}
		if sec == nil || sec.Type != elf.SHT_DYNSYM {
			continue
		}
		size := uint64(24)
		if f.Class == elf.ELFCLASS32 {
			size = 16
		}
		if sec.Entsize != size || sec.Size%size != 0 || sec.Size > symbolBudget || sec.Flags&elf.SHF_ALLOC == 0 || int(sec.Link) >= len(f.Sections) {
			limited = true
			continue
		}
		pool := f.Sections[sec.Link]
		if pool == nil || pool.Type != elf.SHT_STRTAB || pool.Size > nameBudget || pool.Flags&elf.SHF_ALLOC == 0 {
			limited = true
			continue
		}
		symbols, validSymbols := nativeRATSectionBytes(sec, data)
		names, validNames := nativeRATSectionBytes(pool, data)
		if !validSymbols || !validNames {
			limited = true
			continue
		}
		symbolBudget -= sec.Size
		nameBudget -= pool.Size
		for at := uint64(0); at < uint64(len(symbols)); at += size {
			sym := symbols[at : at+size]
			nameAt := uint64(f.ByteOrder.Uint32(sym))
			if nameAt >= uint64(len(names)) {
				limited = true
				continue
			}
			info, shndx := sym[4], f.ByteOrder.Uint16(sym[6:])
			if f.Class == elf.ELFCLASS32 {
				info, shndx = sym[12], f.ByteOrder.Uint16(sym[14:])
			}
			binding, typ := elf.ST_BIND(info), elf.ST_TYPE(info)
			if (binding != elf.STB_GLOBAL && binding != elf.STB_WEAK) || typ != elf.STT_FUNC {
				continue
			}
			imported := shndx == uint16(elf.SHN_UNDEF)
			if !imported {
				if int(shndx) >= len(f.Sections) || f.Sections[shndx] == nil {
					continue
				}
				code := f.Sections[shndx]
				address := f.ByteOrder.Uint64(sym[8:])
				if f.Class == elf.ELFCLASS32 {
					address = uint64(f.ByteOrder.Uint32(sym[4:]))
				}
				if f.Machine == elf.EM_ARM {
					address &^= 1 // Thumb functions carry their instruction-state bit.
				}
				if code.Type != elf.SHT_PROGBITS || code.Flags&(elf.SHF_ALLOC|elf.SHF_EXECINSTR) != elf.SHF_ALLOC|elf.SHF_EXECINSTR ||
					address < code.Addr || address-code.Addr >= code.Size {
					continue
				}
				if _, valid := nativeRATSectionBytes(code, data); !valid {
					limited = true
					continue
				}
			}
			maxEnd := nameAt + (16 << 10) + 1
			if maxEnd > uint64(len(names)) {
				maxEnd = uint64(len(names))
			}
			if maxEnd-nameAt > nameInspectionBudget {
				maxEnd = nameAt + nameInspectionBudget
			}
			if maxEnd == nameAt {
				return true
			}
			end := bytes.IndexByte(names[nameAt:maxEnd], 0)
			if end < 0 {
				nameInspectionBudget -= maxEnd - nameAt
				limited = true
				continue
			}
			nameInspectionBudget -= uint64(end) + 1
			name := names[nameAt : nameAt+uint64(end)]
			if len(name) > 0 && nativeRATPrintable(name) {
				visit(string(name), pool.Offset+nameAt, imported)
			}
		}
	}
	return limited
}
