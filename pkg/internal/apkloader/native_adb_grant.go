package apkloader

import (
	"bytes"
	"debug/elf"
	"fmt"
	"strings"
)

// NativeADBSecureSettingsGrantTarget recognizes a complete pm grant command,
// not documentation mentioning the permission. A format target stays unresolved.
func NativeADBSecureSettingsGrantTarget(value string) (string, bool) {
	for _, c := range []byte(value) {
		if c < 32 && c != '\t' || c > 126 {
			return "", false
		}
	}
	fields := strings.Fields(strings.TrimPrefix(value, "shell:"))
	if len(fields) < 4 || (fields[0] != "pm" && fields[0] != "/system/bin/pm") || fields[1] != "grant" {
		return "", false
	}
	fields = fields[2:]
	if len(fields) == 4 && fields[0] == "--user" {
		if fields[1] != "current" && fields[1] != "all" {
			for _, c := range fields[1] {
				if c < '0' || c > '9' {
					return "", false
				}
			}
		}
		fields = fields[2:]
	}
	if len(fields) != 2 || fields[1] != "android.permission.WRITE_SECURE_SETTINGS" {
		return "", false
	}
	target := fields[0]
	if target == "%s" || target == "%1$s" {
		return target, true
	}
	segments := strings.Split(target, ".")
	if len(segments) < 2 {
		return "", false
	}
	for _, segment := range segments {
		if len(segment) == 0 || !(segment[0] >= 'a' && segment[0] <= 'z' || segment[0] >= 'A' && segment[0] <= 'Z') {
			return "", false
		}
		for _, c := range segment {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
				return "", false
			}
		}
	}
	return target, true
}

// Pairing and a grant command must coexist in ELF data. These are static
// witnesses; the APK-level rule additionally requires the manifest and SPAKE2.
func scanNativeADBGrant(rep *NativeScanReport, f *elf.File, data []byte) {
	if rep == nil || f == nil {
		return
	}
	const budget = 32 << 20
	remaining := budget
	var commands, pairing, exports []NativeContextReference
	seenExports := map[string]bool{}
	limited := nativeRATDynamicSymbols(f, data, func(name string, offset uint64, imported bool) {
		if imported || (name != "adb_pair_run_on_fd" && name != "adb_pair_shell_grant") || seenExports[name] || len(exports) >= 2 {
			return
		}
		seenExports[name] = true
		exports = append(exports, NativeContextReference{Kind: "wireless_adb_grant", Section: ".dynstr", Value: name, Offset: offset, CompleteCString: true})
	})
	for index, sec := range f.Sections {
		if index >= 4096 || remaining == 0 {
			limited = true
			break
		}
		if sec == nil {
			continue
		}
		isData := (sec.Name == ".rodata" || strings.HasPrefix(sec.Name, ".rodata.") || sec.Name == ".data.rel.ro") &&
			sec.Type == elf.SHT_PROGBITS && sec.Flags&elf.SHF_ALLOC != 0
		if !isData || sec.Flags&elf.SHF_COMPRESSED != 0 || sec.Offset > uint64(len(data)) || sec.Size > uint64(len(data))-sec.Offset {
			continue
		}
		length := sec.Size
		if length > uint64(remaining) {
			length = uint64(remaining)
		}
		limited = limited || length != sec.Size
		body := data[sec.Offset : sec.Offset+length]
		remaining -= len(body)
		for start := 0; start < len(body); {
			end := bytes.IndexByte(body[start:], 0)
			if end < 0 {
				break
			}
			end += start
			if end-start <= 64<<10 {
				value := string(body[start:end])
				ref := NativeContextReference{Kind: "wireless_adb_grant", Section: sec.Name, Value: value, Offset: sec.Offset + uint64(start), CompleteCString: true}
				if _, ok := NativeADBSecureSettingsGrantTarget(value); ok && len(commands) < 4 {
					commands = append(commands, ref)
				}
				if value == "adb pairing_auth aes-128-gcm key" && len(pairing) == 0 {
					pairing = append(pairing, ref)
				}
			}
			start = end + 1
		}
	}
	if len(commands) == 0 || len(pairing) == 0 && len(exports) == 0 {
		return
	}
	item := mkFinding("wireless_adb_secure_settings_grant", "inventory", "info", "Native Wireless ADB secure-settings grant capability",
		"One ELF contains a WRITE_SECURE_SETTINGS pm grant command and ADB pairing protocol or defined function evidence. APK permissions and the SPAKE2 component must be correlated separately; pairing, command execution and a successful grant are unverified.")
	item.ContextReferences = append(append(commands, pairing...), exports...)
	var evidence []string
	for _, ref := range item.ContextReferences {
		evidence = append(evidence, fmt.Sprintf("section=%s; file_offset=0x%x; string=%q", ref.Section, ref.Offset, ref.Value))
	}
	item.Evidence = strings.Join(evidence, "\n")
	if limited {
		item.Evidence += "\nELF inspection was incomplete: data is bounded to 32 MiB / 4096 sections; dynamic symbols and names are bounded separately; malformed ranges are skipped"
	}
	rep.Findings = append(rep.Findings, item)
}
