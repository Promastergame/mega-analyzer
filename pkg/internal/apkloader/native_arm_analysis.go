package apkloader

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/nativearm"
	"mega-analyzer/pkg/internal/types"
)

// IsARMNativeELF selects the Go ARM engine before an optional native bridge.
// It only identifies the header; normal ELF parsing still validates the file.
func IsARMNativeELF(data []byte) bool {
	if len(data) < 20 || !bytes.HasPrefix(data, []byte(elf.ELFMAG)) {
		return false
	}
	var order binary.ByteOrder
	switch data[5] {
	case byte(elf.ELFDATA2LSB):
		order = binary.LittleEndian
	case byte(elf.ELFDATA2MSB):
		order = binary.BigEndian
	default:
		return false
	}
	machine := elf.Machine(order.Uint16(data[18:20]))
	return data[4] == byte(elf.ELFCLASS32) && machine == elf.EM_ARM ||
		data[4] == byte(elf.ELFCLASS64) && machine == elf.EM_AARCH64
}

const nativeARMCodeBudget = 16 << 20
const nativeARMMaxCallSites = 256

type nativeARMFunctionRange struct {
	start, size uint64
	section     int
}

// scanELFARMCode bounds local instruction analysis to defined ELF functions.
// ARM32 additionally requires mapping symbols to distinguish ARM, Thumb and
// embedded literal pools. No whole-program reachability or data flow is inferred.
func scanELFARMCode(rep *NativeScanReport, f *elf.File, data []byte) {
	if rep == nil || f == nil || f.Machine != elf.EM_ARM && f.Machine != elf.EM_AARCH64 {
		return
	}
	coverage := &types.NativeCodeAnalysis{Status: "partial", Limitations: []string{
		"Bounded local constant propagation over a supported instruction subset; no general control/data-flow or runtime analysis.",
		"Function symbols are required; ARM32 also requires ARM/Thumb mapping symbols. Missing metadata and unsupported instructions reduce coverage.",
		"Only local register constants are recovered; memory contents and stack arguments are unknown. Calls discard caller-saved values; unknown/conditional instructions and branch joins discard tracked constants.",
	}}
	rep.CodeAnalysis = coverage
	if f.Data != elf.ELFDATA2LSB || len(f.Sections) > 4096 ||
		f.Machine == elf.EM_ARM && f.Class != elf.ELFCLASS32 || f.Machine == elf.EM_AARCH64 && f.Class != elf.ELFCLASS64 {
		coverage.Status = "unavailable"
		coverage.Limitations = append(coverage.Limitations, "This instruction pass supports little-endian ELF32 ARM and ELF64 AArch64 only.")
		return
	}
	functions, limited := nativeARMFunctions(f, data)
	coverage.LimitReached = limited
	mappings, mappingLimit := nativeARMMappingSymbols(f, data)
	if mappingLimit {
		coverage.Status, coverage.LimitReached = "unavailable", true
		coverage.Limitations = append(coverage.Limitations, "Mapping-symbol metadata was malformed, unavailable within the read budget, or exceeded the symbol limit; code/data boundaries could not be established.")
		return
	}
	imports := nativeARMPLTImports(f, data)
	resolve := func(target uint64) string { return imports[target] }
	remaining := nativeARMCodeBudget
	seenCalls := make(map[uint64]bool)
	seenSyscalls := make(map[uint64]bool)
	for _, function := range functions {
		sec := f.Sections[function.section]
		start, end := function.start, function.start+function.size
		regions := mappings[function.section]
		if f.Machine == elf.EM_ARM && len(regions) == 0 {
			coverage.SkippedFunctions++
			continue
		}
		mode := nativearm.AArch64
		at, scanned := start, false
		for at < end {
			until := end
			if len(regions) > 0 {
				index := sort.Search(len(regions), func(i int) bool { return regions[i].address > at }) - 1
				if index < 0 {
					at = regions[0].address
					continue
				}
				if index+1 < len(regions) && regions[index+1].address < until {
					until = regions[index+1].address
				}
				if f.Machine == elf.EM_ARM && regions[index].mode == 't' {
					mode = nativearm.Thumb
				} else if f.Machine == elf.EM_ARM && regions[index].mode == 'a' {
					mode = nativearm.ARM
				} else if f.Machine == elf.EM_AARCH64 && regions[index].mode == 'x' {
					mode = nativearm.AArch64
				} else {
					at = until
					continue
				}
			}
			if until <= at {
				break
			}
			size := until - at
			if size > uint64(remaining) {
				size = uint64(remaining)
				coverage.LimitReached = true
			}
			alignment := uint64(4)
			if mode == nativearm.Thumb {
				alignment = 2
			}
			if at%alignment != 0 || size < alignment {
				at = until
				continue
			}
			offset := sec.Offset + at - sec.Addr
			code, ok := nativeARMFileBytes(data, offset, size)
			if !ok {
				at = until
				continue
			}
			result := nativearm.Analyze(code, at, mode, resolve)
			scanned = true
			remaining -= len(code)
			coverage.DecodedInstructions += result.Coverage.Decoded
			coverage.UnknownInstructions += result.Coverage.Unknown
			coverage.ConditionalInstructions += result.Coverage.Conditional
			coverage.BytesScanned += result.Coverage.Bytes
			coverage.LimitReached = coverage.LimitReached || result.Coverage.LimitReached
			coverage.Truncated = coverage.Truncated || result.Coverage.Truncated
			for _, call := range result.Calls {
				if call.Name == "" || seenCalls[call.Address] {
					continue
				}
				if len(seenCalls) >= nativeARMMaxCallSites {
					coverage.LimitReached = true
					break
				}
				seenCalls[call.Address] = true
				if len(coverage.CallSites) >= nativeARMMaxCallSites {
					coverage.LimitReached = true
					break
				}
				coverage.CallSites = append(coverage.CallSites, types.NativeCallSite{
					Address: call.Address, FileOffset: offset + call.Address - at, Target: call.Target,
					Name: call.Name, Arguments: nativeARMArguments(call.Args),
				})
			}
			for _, syscall := range result.Syscalls {
				if seenSyscalls[syscall.Address] {
					continue
				}
				if len(seenSyscalls) >= nativeARMMaxCallSites {
					coverage.LimitReached = true
					break
				}
				seenSyscalls[syscall.Address] = true
				name := nativeARMSyscallName(syscall.ABI, syscall.Number)
				number := syscall.Number
				site := types.NativeCallSite{Address: syscall.Address, FileOffset: offset + syscall.Address - at,
					Name: name, ABI: syscall.ABI, Number: &number, Arguments: nativeARMArguments(syscall.Args)}
				// Replace the generic syscall import call with its locally
				// recovered ABI identity instead of displaying the call twice.
				replaced := false
				for i := range coverage.CallSites {
					if coverage.CallSites[i].Address == site.Address {
						site.Target = coverage.CallSites[i].Target
						coverage.CallSites[i], replaced = site, true
						break
					}
				}
				if !replaced && len(coverage.CallSites) < nativeARMMaxCallSites {
					coverage.CallSites = append(coverage.CallSites, site)
				} else if !replaced {
					coverage.LimitReached = true
				}
				if name == "memfd_create" {
					fileOffset := site.FileOffset
					finding := mkFinding("arm-syscall-memfd-create", "capability", "info", "ARM memfd_create syscall call site",
						"Static local argument recovery identifies memfd_create; anonymous memory-file creation does not establish executable content or runtime execution")
					finding.FileOffset = &fileOffset
					finding.Evidence = fmt.Sprintf("%s syscall %d = memfd_create at VA 0x%x (file offset 0x%x); number recovered from supported instructions%s", syscall.ABI, syscall.Number, site.Address, fileOffset, nativeARMCallOrigin(syscall.FromCall))
					rep.Findings = append(rep.Findings, finding)
				}
				nativeARMExecutionFinding(rep, site)
			}
			at = until
			if remaining == 0 {
				coverage.LimitReached = true
				break
			}
		}
		if scanned {
			coverage.Functions++
		} else {
			coverage.SkippedFunctions++
		}
		if remaining == 0 {
			break
		}
	}
	if coverage.Functions == 0 {
		coverage.Status = "unavailable"
	}
	sort.Slice(coverage.CallSites, func(i, j int) bool { return coverage.CallSites[i].Address < coverage.CallSites[j].Address })
}

func nativeARMExecutionFinding(rep *NativeScanReport, site types.NativeCallSite) {
	severity, title := "info", ""
	switch site.Name {
	case "execve", "execveat":
		title = "ARM process-execution syscall call site"
		severity = "high"
	case "mprotect":
		if len(site.Arguments) > 2 && site.Arguments[2].Known && site.Arguments[2].Value&7 == 7 {
			title, severity = "ARM syscall requests writable executable memory", "medium"
		}
	}
	if title == "" {
		return
	}
	for _, finding := range rep.Findings {
		if finding.ID == "import-"+site.Name || finding.ID == "arm-syscall-"+site.Name {
			// Retain one scored capability per API. The per-call arguments
			// and addresses remain available in CodeAnalysis.CallSites.
			return
		}
	}
	offset := site.FileOffset
	finding := mkFinding("arm-syscall-"+site.Name, "capability", severity, title,
		"Supported local instructions establish a syscall number and call site; reachability, argument provenance and actual runtime execution remain unverified")
	finding.FileOffset = &offset
	finding.Evidence = fmt.Sprintf("%s syscall %d = %s at VA 0x%x (file offset 0x%x)", site.ABI, *site.Number, site.Name, site.Address, site.FileOffset)
	if site.Name == "mprotect" {
		finding.Evidence += "; locally recovered protection flags include PROT_READ | PROT_WRITE | PROT_EXEC"
	}
	rep.Findings = append(rep.Findings, finding)
}

func nativeARMCallOrigin(fromCall bool) string {
	if fromCall {
		return "; call target resolved locally through relocation-backed PLT for syscall"
	}
	return "; SVC instruction"
}

func nativeARMArguments(arguments []nativearm.Constant) []types.NativeArgument {
	out := make([]types.NativeArgument, len(arguments))
	for i, argument := range arguments {
		out[i] = types.NativeArgument{Known: argument.Known, Value: argument.Value}
	}
	return out
}

func nativeARMSyscallName(abi string, number uint64) string {
	if abi == "arm-eabi" {
		switch number {
		case 4:
			return "write"
		case 11:
			return "execve"
		case 26:
			return "ptrace"
		case 125:
			return "mprotect"
		case 172:
			return "prctl"
		case 192:
			return "mmap2"
		case 281:
			return "socket"
		case 283:
			return "connect"
		case 291:
			return "recv"
		case 292:
			return "recvfrom"
		case 384:
			return "getrandom"
		case 385:
			return "memfd_create"
		case 387:
			return "execveat"
		}
	} else if abi == "aarch64-linux" {
		switch number {
		case 64:
			return "write"
		case 117:
			return "ptrace"
		case 167:
			return "prctl"
		case 198:
			return "socket"
		case 203:
			return "connect"
		case 207:
			return "recvfrom"
		case 221:
			return "execve"
		case 222:
			return "mmap"
		case 226:
			return "mprotect"
		case 278:
			return "getrandom"
		case 279:
			return "memfd_create"
		case 281:
			return "execveat"
		}
	}
	return fmt.Sprintf("syscall_%d", number)
}

func nativeARMFunctions(f *elf.File, data []byte) ([]nativeARMFunctionRange, bool) {
	var out []nativeARMFunctionRange
	seen := make(map[[3]uint64]bool)
	count := 0
	for _, table := range f.Sections {
		if table.Type != elf.SHT_SYMTAB && table.Type != elf.SHT_DYNSYM {
			continue
		}
		width := 16
		if f.Class == elf.ELFCLASS64 {
			width = 24
		}
		raw, ok := nativeARMSectionData(table, data, 4<<20)
		if !ok || table.Entsize != uint64(width) || len(raw)%width != 0 {
			continue
		}
		count += len(raw) / width
		if count > 1<<18 {
			return out, true
		}
		for at := width; at+width <= len(raw); at += width {
			sym := raw[at : at+width]
			info, section := sym[12], int(binary.LittleEndian.Uint16(sym[14:]))
			value, size := uint64(binary.LittleEndian.Uint32(sym[4:])), uint64(binary.LittleEndian.Uint32(sym[8:]))
			if width == 24 {
				info, section = sym[4], int(binary.LittleEndian.Uint16(sym[6:]))
				value, size = binary.LittleEndian.Uint64(sym[8:]), binary.LittleEndian.Uint64(sym[16:])
			}
			if elf.ST_TYPE(info) != elf.STT_FUNC || section == 0 || section >= len(f.Sections) || size == 0 || size > 1<<20 {
				continue
			}
			if f.Machine == elf.EM_ARM {
				value &^= 1
			}
			sec := f.Sections[section]
			if sec.Type != elf.SHT_PROGBITS || sec.Flags&(elf.SHF_ALLOC|elf.SHF_EXECINSTR) != elf.SHF_ALLOC|elf.SHF_EXECINSTR ||
				sec.Flags&elf.SHF_COMPRESSED != 0 || sec.Offset > uint64(len(data)) || sec.Size > uint64(len(data))-sec.Offset ||
				value < sec.Addr || size > sec.Size || value-sec.Addr > sec.Size-size || value > ^uint64(0)-size {
				continue
			}
			key := [3]uint64{uint64(section), value, size}
			if !seen[key] {
				seen[key] = true
				out = append(out, nativeARMFunctionRange{value, size, section})
			}
			if len(out) >= 8192 {
				return out, true
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].start == out[j].start {
			return out[i].size > out[j].size
		}
		return out[i].start < out[j].start
	})
	return out, false
}

// nativeARMPLTImports resolves imported targets from instruction operands and
// jump-slot relocations, independent of linker PLT slot order or size.
func nativeARMPLTImports(f *elf.File, data []byte) map[uint64]string {
	got := nativeARMImportGOT(f, data)
	targets := make(map[uint64]string)
	if len(got) == 0 {
		return targets
	}
	remaining := nativeARMCodeBudget
	for _, sec := range f.Sections {
		if sec.Type != elf.SHT_PROGBITS || sec.Flags&(elf.SHF_ALLOC|elf.SHF_EXECINSTR) != elf.SHF_ALLOC|elf.SHF_EXECINSTR {
			continue
		}
		raw, ok := nativeARMSectionData(sec, data, nativeARMCodeBudget)
		if !ok {
			continue
		}
		if len(raw) > remaining {
			raw = raw[:remaining]
		}
		remaining -= len(raw)
		for at := 0; at+12 <= len(raw); at += 4 {
			va := sec.Addr + uint64(at)
			if va < sec.Addr {
				break
			}
			a, b, c := binary.LittleEndian.Uint32(raw[at:]), binary.LittleEndian.Uint32(raw[at+4:]), binary.LittleEndian.Uint32(raw[at+8:])
			var address uint64
			if f.Machine == elf.EM_ARM {
				if a&0xfffff000 != 0xe28fc000 || b&0xfffff000 != 0xe28cc000 || c&0xfffff000 != 0xe5bcf000 {
					continue
				}
				address = va + 8 + uint64(nativeARMRotatedImm(a)) + uint64(nativeARMRotatedImm(b)) + uint64(c&0xfff)
				if address > 0xffffffff {
					continue
				}
			} else {
				if at+16 > len(raw) || a&0x9f00001f != 0x90000010 || b&0xffc003ff != 0xf9400211 ||
					c&0xffc003ff != 0x91000210 || binary.LittleEndian.Uint32(raw[at+12:]) != 0xd61f0220 {
					continue
				}
				imm := int64(((a>>5)&0x7ffff)<<2 | (a>>29)&3)
				imm = (imm << 43) >> 31 // sign-extend 21 bits, then shift 12
				page, ok := nativeARMAddSigned(va&^4095, imm)
				if !ok {
					continue
				}
				loadOffset := uint64((b>>10)&0xfff) * 8
				if page > ^uint64(0)-loadOffset {
					continue
				}
				address = page + loadOffset
				if ((c >> 10) & 0xfff) != uint32(address&4095) {
					continue
				}
			}
			if name := got[address]; name != "" {
				targets[va] = name
			}
		}
		if remaining == 0 {
			break
		}
	}
	return targets
}

func nativeARMAddSigned(base uint64, delta int64) (uint64, bool) {
	if delta >= 0 {
		if base > ^uint64(0)-uint64(delta) {
			return 0, false
		}
		return base + uint64(delta), true
	}
	// Avoid signed overflow for MinInt64 as well as address underflow.
	magnitude := uint64(-(delta + 1)) + 1
	if base < magnitude {
		return 0, false
	}
	return base - magnitude, true
}

func nativeARMImportGOT(f *elf.File, data []byte) map[uint64]string {
	out := make(map[uint64]string)
	count := 0
	for _, rel := range f.Sections {
		if rel.Type != elf.SHT_REL && rel.Type != elf.SHT_RELA || int(rel.Link) >= len(f.Sections) {
			continue
		}
		table := f.Sections[rel.Link]
		width, symWidth := 8, 16
		if f.Class == elf.ELFCLASS64 {
			width, symWidth = 16, 24
		}
		if rel.Type == elf.SHT_RELA {
			if symWidth == 16 {
				width = 12
			} else {
				width = 24
			}
		}
		if rel.Entsize != uint64(width) || table.Type != elf.SHT_DYNSYM || table.Entsize != uint64(symWidth) ||
			int(table.Link) >= len(f.Sections) || f.Sections[table.Link].Type != elf.SHT_STRTAB {
			continue
		}
		raw, ok := nativeARMSectionData(rel, data, 4<<20)
		syms, symOK := nativeARMSectionData(table, data, 4<<20)
		names, namesOK := nativeARMSectionData(f.Sections[table.Link], data, 8<<20)
		if !ok || !symOK || !namesOK || len(raw)%width != 0 || len(syms)%symWidth != 0 {
			continue
		}
		count += len(raw) / width
		if count > 1<<18 {
			break
		}
		for at := 0; at+width <= len(raw); at += width {
			address, info := uint64(binary.LittleEndian.Uint32(raw[at:])), uint64(binary.LittleEndian.Uint32(raw[at+4:]))
			index, kind := info>>8, info&255
			if symWidth == 24 {
				address, info = binary.LittleEndian.Uint64(raw[at:]), binary.LittleEndian.Uint64(raw[at+8:])
				index, kind = info>>32, info&0xffffffff
			}
			if f.Machine == elf.EM_ARM && kind != uint64(elf.R_ARM_JUMP_SLOT) || f.Machine == elf.EM_AARCH64 && kind != uint64(elf.R_AARCH64_JUMP_SLOT) || index == 0 || index >= uint64(len(syms)/symWidth) {
				continue
			}
			sym := syms[index*uint64(symWidth) : (index+1)*uint64(symWidth)]
			sectionAt := 14
			if symWidth == 24 {
				sectionAt = 6
			}
			if binary.LittleEndian.Uint16(sym[sectionAt:]) != uint16(elf.SHN_UNDEF) {
				continue
			}
			nameAt := uint64(binary.LittleEndian.Uint32(sym))
			if nameAt >= uint64(len(names)) {
				continue
			}
			tail := names[nameAt:]
			if len(tail) > 256 {
				tail = tail[:256]
			}
			end := bytes.IndexByte(tail, 0)
			if end <= 0 {
				continue
			}
			name := nativeImportName(string(tail[:end]))
			if strings.IndexAny(name, "\r\n\t") >= 0 {
				continue
			}
			if old, ok := out[address]; ok && old != name {
				out[address] = ""
			} else if !ok {
				out[address] = name
			}
		}
	}
	return out
}
