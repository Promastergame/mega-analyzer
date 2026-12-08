package apkloader

import (
	"bytes"
	"debug/elf"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// NativeContextReference retains a complete C string, with its file location.
// Context is a bounded printable view around that string; it never replaces it.
type NativeContextReference struct {
	Kind            string                 `json:"kind"`
	Section         string                 `json:"section"`
	Value           string                 `json:"value"` // complete original bytes, not the display preview
	Context         string                 `json:"context,omitempty"`
	Offset          uint64                 `json:"offset"`
	JNIClass        string                 `json:"jni_class,omitempty"` // set only for a defined dynamic Java_* export
	CompleteCString bool                   `json:"complete_cstring"`    // false for a printable suffix after binary bytes
	Previews        []NativeContextPreview `json:"previews,omitempty"`
}

type NativeContextPreview struct {
	Value   string   `json:"value"`
	Offset  uint64   `json:"offset"`
	Matches []string `json:"matches"`
}

type nativeContextHit struct {
	start, end, priority int
	marker               string
}

type nativeContextCandidate struct {
	ref      NativeContextReference
	priority int
}

// NativeContextReferences extracts targeted forensic references, not a strings
// dump. Section bounds, total inspected bytes and output are bounded separately.
func NativeContextReferences(data []byte) ([]NativeContextReference, bool) {
	if !bytes.HasPrefix(data, []byte(elf.ELFMAG)) {
		return nil, false
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer f.Close()
	return nativeELFContextReferences(f, data)
}

func nativeELFContextReferences(f *elf.File, data []byte) ([]NativeContextReference, bool) {
	const maxBytes, maxValue, maxOutput, maxPerKind = 32 << 20, 64 << 10, 192 << 10, 16
	exports, exportLimited := nativeContextJNIExports(f, data)
	rustStrings := bytes.Contains(data, []byte(".cargo")) || bytes.Contains(data, []byte("/rustc/")) || bytes.Contains(data, []byte("/rust/deps/"))
	candidates := make(map[string][]nativeContextCandidate)
	seen := make(map[string]bool)
	remaining, limited := maxBytes, exportLimited
	for index, sec := range f.Sections {
		if index >= 4096 {
			limited = true
			break
		}
		if sec == nil || sec.Flags&elf.SHF_COMPRESSED != 0 ||
			(sec.Name != ".dynstr" && sec.Name != ".rodata" && !strings.HasPrefix(sec.Name, ".rodata.")) {
			continue
		}
		if sec.Type != elf.SHT_STRTAB && sec.Type != elf.SHT_PROGBITS || sec.Offset > uint64(len(data)) || sec.Size > uint64(len(data))-sec.Offset {
			limited = true
			continue
		}
		length := sec.Size
		if length > uint64(remaining) {
			length = uint64(remaining)
		}
		if length != sec.Size {
			limited = true
		}
		body := data[sec.Offset : sec.Offset+length]
		remaining -= len(body)
		for start := 0; start < len(body); {
			end := bytes.IndexByte(body[start:], 0)
			if end < 0 { // an unterminated tail is not a complete string
				break
			}
			end += start
			raw := body[start:end]
			at := start
			start = end + 1
			complete := nativeContextPrintable(raw)
			if !complete {
				// Binary table bytes may precede a printable C-string suffix.
				// Keep the reference with an explicit uncertain start boundary.
				begin := len(raw)
				for begin > 0 && raw[begin-1] >= 32 && raw[begin-1] <= 126 {
					begin--
				}
				raw, at = raw[begin:], at+begin
			}
			if len(raw) < 3 {
				continue
			}
			value := string(raw)
			kinds := nativeContextKinds(value)
			if len(kinds) == 0 {
				continue
			}
			if len(raw) > maxValue {
				limited = true // do not present a truncated string as complete evidence
				continue
			}
			for _, kind := range kinds {
				key := kind + "\x00" + value
				if seen[key] {
					continue
				}
				hits := nativeContextHits(value, kind)
				priority := 4
				for _, hit := range hits {
					if hit.priority < priority {
						priority = hit.priority
					}
				}
				bucket := candidates[kind]
				if len(bucket) >= maxPerKind {
					limited = true
					if kind != "build_source_paths" || priority >= bucket[len(bucket)-1].priority {
						continue
					}
					// A late user-project path replaces an earlier dependency or
					// compiler path before the per-category selection is final.
					bucket = bucket[:len(bucket)-1]
				}
				seen[key] = true
				contextStart, contextEnd := at-40, end+40
				if contextStart < 0 {
					contextStart = 0
				}
				if contextEnd > len(body) {
					contextEnd = len(body)
				}
				ref := NativeContextReference{Kind: kind, Section: sec.Name, Value: value, Offset: sec.Offset + uint64(at),
					Context: nativeContextWindow(body[contextStart:contextEnd]), CompleteCString: complete}
				if sec.Name == ".dynstr" {
					ref.JNIClass = exports[value]
				}
				usePreview := len(value) > 256 || len(value) > 80 && (rustStrings || nativeContextHasJoinedCase(value))
				if kind == "build_source_paths" {
					// A genuine path is useful in full. A path inside a larger
					// concatenation may use a preview, with the entire matched
					// path (not just its extension) retained inside that window.
					usePreview = usePreview && len(hits) > 0 && (hits[0].start != 0 || hits[len(hits)-1].end != len(value))
				}
				if usePreview && sec.Name != ".dynstr" && kind != "jni_namespace" && !strings.HasPrefix(value, "Java_") {
					var previewLimited bool
					ref.Previews, previewLimited = nativeContextPreviews(value, ref.Offset, hits)
					limited = limited || previewLimited
					if len(ref.Previews) > 0 {
						ref.Context = ref.Previews[0].Value
					}
				}
				bucket = append(bucket, nativeContextCandidate{ref, priority})
				if kind == "build_source_paths" {
					sort.SliceStable(bucket, func(i, j int) bool { return bucket[i].priority < bucket[j].priority })
				}
				candidates[kind] = bucket
			}
		}
	}
	keys := make([]string, 0, len(candidates))
	for kind := range candidates {
		keys = append(keys, kind)
	}
	sort.Strings(keys)
	// Reserve the total output budget for prioritized build attribution first.
	for i, kind := range keys {
		if kind == "build_source_paths" {
			keys[0], keys[i] = keys[i], keys[0]
			break
		}
	}
	var refs []NativeContextReference
	output := 0
	retainedRaw := make(map[string]bool)
	for _, kind := range keys {
		for _, candidate := range candidates[kind] {
			if !retainedRaw[candidate.ref.Value] && output+len(candidate.ref.Value) > maxOutput {
				limited = true
				continue
			}
			refs = append(refs, candidate.ref)
			if !retainedRaw[candidate.ref.Value] {
				retainedRaw[candidate.ref.Value] = true
				output += len(candidate.ref.Value)
			}
		}
	}
	return refs, limited
}

func nativeContextHasJoinedCase(value string) bool {
	for i := 1; i < len(value); i++ {
		if value[i-1] >= 'a' && value[i-1] <= 'z' && value[i] >= 'A' && value[i] <= 'Z' {
			return true
		}
	}
	return false
}

var nativeBuildPathPattern = regexp.MustCompile(`(?i)(?:[a-z]:[\\/]|/(?:users|home|rustc|rust)/|\.cargo[\\/]registry[\\/]|(?:\.\.[\\/])*src[\\/])[^\x00\r\n\t"]{0,512}?\.(?:rs|go)(?::[0-9]+)?`)

func nativeBuildPathPriority(path string) int {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	switch {
	case strings.Contains(p, "/rustc/") || strings.Contains(p, "/.rustup/") || strings.Contains(p, "/rust/deps/"):
		return 3
	case strings.Contains(p, ".cargo/registry/"), strings.Contains(p, ".cargo/registry"):
		return 2
	case strings.Contains(p, ":/users/") || strings.Contains(p, "/users/") || strings.Contains(p, "/home/"):
		return 0
	default:
		return 1
	}
}

func nativeContextHits(value, kind string) []nativeContextHit {
	// Keep byte offsets stable: Unicode lowercasing can change the encoded
	// length before a marker. All searched markers are ASCII.
	lowerBytes := []byte(value)
	for i, b := range lowerBytes {
		if b >= 'A' && b <= 'Z' {
			lowerBytes[i] = b + ('a' - 'A')
		}
	}
	lower := string(lowerBytes)
	var hits []nativeContextHit
	if kind == "build_source_paths" {
		for _, span := range nativeBuildPathPattern.FindAllStringIndex(value, -1) {
			path := value[span[0]:span[1]]
			priority := nativeBuildPathPriority(path)
			hits = append(hits, nativeContextHit{span[0], span[1], priority, path})
		}
		if len(hits) > 0 {
			return hits
		}
	}
	markers := map[string][]string{
		"build_source_paths":     {`c:\users\`, "/users/", "/home/", ".cargo/registry", `.cargo\registry`, "/rustc/", ".rs", ".go"},
		"proxy_tunnel":           {"vless", "vmess", "reality", "sing-box", "xray", "trojan-go"},
		"key_exchange_reference": {"x25519"},
		"android_api_reference":  {"$ussdresponsecallback", "contactsdata", "smsmanager", "android/telephony/", "android/provider/contactscontract"},
		"json_protocol_keys":     {"task_id", `"upload"`},
		"brand_reference":        {"metamask", "trustwallet", "phantom", "exodus", "binance", "coinbase"},
		"crypto_reference":       {"walletaddress", "cryptowallet", "bitcoinwallet", "ethereumwallet", "wallet_address", "btc_address", "eth_address", "crypto_address", "bitcoin", "ethereum", "monero", "litecoin", "cryptocurrency", "cryptopayment", "miningpool", "blockchain", "web3j", "bitcoinj"},
		"jni_namespace":          {"java_"},
	}[kind]
	for _, marker := range markers {
		for start := 0; start < len(lower); {
			at := strings.Index(lower[start:], marker)
			if at < 0 {
				break
			}
			at += start
			end := at + len(marker)
			priority := 4
			if kind == "build_source_paths" {
				priority = nativeBuildPathPriority(value)
			}
			hits = append(hits, nativeContextHit{at, end, priority, value[at:end]})
			start = end
		}
	}
	return hits
}

func nativeContextPreviews(value string, base uint64, hits []nativeContextHit) ([]NativeContextPreview, bool) {
	const maxPreviews = 128
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].start < hits[j].start })
	var previews []NativeContextPreview
	var starts, ends []int
	limited := false
	for _, hit := range hits {
		start, end := hit.start-32, hit.end+32
		if start < 0 {
			start = 0
		}
		if end > len(value) {
			end = len(value)
		}
		// Respect UTF-8 boundaries without extending the byte window.
		for start < hit.start && !utf8.RuneStart(value[start]) {
			start++
		}
		for end > hit.end && end < len(value) && !utf8.RuneStart(value[end]) {
			end--
		}
		if len(previews) > 0 && start <= ends[len(ends)-1] && end-starts[len(starts)-1] <= 512 {
			last := len(previews) - 1
			if end > ends[last] {
				ends[last] = end
				previews[last].Value = value[starts[last]:end]
			}
			previews[last].Matches = append(previews[last].Matches, hit.marker)
			continue
		}
		if len(previews) >= maxPreviews {
			limited = true
			continue
		}
		previews = append(previews, NativeContextPreview{Value: value[start:end], Offset: base + uint64(start), Matches: []string{hit.marker}})
		starts, ends = append(starts, start), append(ends, end)
	}
	return previews, limited
}

func nativeContextJNIExports(f *elf.File, data []byte) (map[string]string, bool) {
	exports := make(map[string]string)
	var symbols *elf.Section
	for _, sec := range f.Sections {
		if sec != nil && sec.Type == elf.SHT_DYNSYM {
			symbols = sec
			break
		}
	}
	if symbols == nil {
		return exports, false
	}
	entrySize := uint64(24)
	if f.Class == elf.ELFCLASS32 {
		entrySize = 16
	}
	bounded := func(sec *elf.Section, maxSize uint64) bool {
		return sec != nil && sec.Flags&elf.SHF_COMPRESSED == 0 && sec.Size <= maxSize &&
			sec.Offset <= uint64(len(data)) && sec.Size <= uint64(len(data))-sec.Offset
	}
	// Validate .dynsym and its actual linked string table before the standard
	// library allocates either section, including decompressed section data.
	if !bounded(symbols, entrySize*65536) || symbols.Entsize != entrySize || symbols.Size%entrySize != 0 || uint64(symbols.Link) >= uint64(len(f.Sections)) {
		return exports, true
	}
	strs := f.Sections[symbols.Link]
	if !bounded(strs, 8<<20) || strs.Type != elf.SHT_STRTAB {
		return exports, true
	}
	syms, err := f.DynamicSymbols()
	if err != nil {
		return exports, true
	}
	for _, sym := range syms {
		binding, kind, visibility := elf.ST_BIND(sym.Info), elf.ST_TYPE(sym.Info), elf.ST_VISIBILITY(sym.Other)
		if sym.Section == elf.SHN_UNDEF || binding != elf.STB_GLOBAL && binding != elf.STB_WEAK ||
			kind != elf.STT_FUNC && kind != elf.STT_GNU_IFUNC && kind != elf.STT_NOTYPE || visibility != elf.STV_DEFAULT && visibility != elf.STV_PROTECTED {
			continue
		}
		if class := NativeJNIClass(sym.Name); class != "" {
			exports[sym.Name] = class
		}
	}
	return exports, false
}

func nativeContextPrintable(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	for _, b := range raw {
		if b < 32 && b != '\t' && b != '\n' && b != '\r' || b == 127 {
			return false
		}
	}
	return true
}

func nativeContextWindow(raw []byte) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == utf8.RuneError {
			return ' '
		}
		return r
	}, string(raw))
}

func nativeContextKinds(value string) []string {
	lower := strings.ToLower(value)
	var kinds []string
	if strings.Contains(lower, `c:\users\`) || strings.Contains(value, "/Users/") || strings.Contains(value, "/home/") ||
		strings.Contains(lower, ".cargo/registry") || strings.Contains(lower, `.cargo\registry`) || strings.Contains(lower, "/rustc/") || nativeSourceExtension(lower) || nativeBuildPathPattern.MatchString(value) {
		kinds = append(kinds, "build_source_paths")
	}
	for _, marker := range []string{"vless", "vmess", "reality", "sing-box", "xray", "trojan-go"} {
		if nativeContextToken(lower, marker) {
			kinds = append(kinds, "proxy_tunnel")
			break
		}
	}
	if nativeContextToken(lower, "x25519") {
		// X25519 is also ordinary cryptography; keep its primitive identity
		// separately so it cannot manufacture a proxy/tunnel verdict.
		kinds = append(kinds, "key_exchange_reference")
	}
	for _, marker := range []string{"$UssdResponseCallback", "ContactsData", "SmsManager", "android/telephony/", "android/provider/ContactsContract"} {
		if strings.Contains(value, marker) {
			kinds = append(kinds, "android_api_reference")
			break
		}
	}
	// A JSON field name or standalone serializer key is a protocol reference,
	// never proof of C2. Ordinary upload prose does not count.
	for _, marker := range []string{"task_id", "upload"} {
		if value == marker || strings.Contains(value, `"`+marker+`"`) {
			kinds = append(kinds, "json_protocol_keys")
			break
		}
	}
	if !strings.Contains(value, `"task_id"`) && value != "task_id" && nativeContextToken(lower, "task_id") {
		kinds = append(kinds, "json_protocol_keys")
	}
	for _, marker := range []string{"metamask", "trustwallet", "phantom", "exodus", "binance", "coinbase"} {
		if strings.Contains(lower, marker) {
			kinds = append(kinds, "brand_reference")
			break
		}
	}
	for _, marker := range []string{"walletaddress", "cryptowallet", "bitcoinwallet", "ethereumwallet", "wallet_address", "btc_address", "eth_address", "crypto_address",
		"bitcoin", "ethereum", "monero", "litecoin", "cryptocurrency", "cryptopayment", "miningpool", "blockchain", "web3j", "bitcoinj"} {
		if nativeContextToken(lower, marker) {
			kinds = append(kinds, "crypto_reference")
			break
		}
	}
	if NativeJNIClass(value) != "" {
		kinds = append(kinds, "jni_namespace")
	}
	return kinds
}

func nativeSourceExtension(value string) bool {
	if !strings.ContainsAny(value, `/\`) {
		return false
	}
	for _, ext := range []string{".rs", ".go"} {
		for start := 0; start < len(value); {
			index := strings.Index(value[start:], ext)
			if index < 0 {
				break
			}
			end := start + index + len(ext)
			if end == len(value) || strings.ContainsRune(": \t\r\n)", rune(value[end])) {
				return true
			}
			start = end
		}
	}
	return false
}

func nativeContextToken(value, token string) bool {
	for start := 0; start < len(value); {
		at := strings.Index(value[start:], token)
		if at < 0 {
			return false
		}
		at += start
		end := at + len(token)
		word := func(b byte) bool { return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' }
		if (at == 0 || !word(value[at-1])) && (end == len(value) || !word(value[end])) {
			return true
		}
		start = end
	}
	return false
}

// NativeJNIClass decodes JNI escapes before separating the native method from
// the declaring Java class. It does not claim that the symbol is exported.
func NativeJNIClass(symbol string) string {
	if !strings.HasPrefix(symbol, "Java_") {
		return ""
	}
	value := strings.TrimPrefix(symbol, "Java_")
	var parts []string
	var token strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '_' {
			token.WriteByte(value[i])
			continue
		}
		if i+1 < len(value) {
			switch value[i+1] {
			case '1', '2', '3':
				token.WriteByte(map[byte]byte{'1': '_', '2': ';', '3': '['}[value[i+1]])
				i++
				continue
			case '0':
				if i+6 <= len(value) {
					if n, err := strconv.ParseUint(value[i+2:i+6], 16, 16); err == nil {
						r := rune(n)
						if utf16.IsSurrogate(r) {
							if i+12 > len(value) || value[i+6:i+8] != "_0" {
								return ""
							}
							low, err := strconv.ParseUint(value[i+8:i+12], 16, 16)
							if err != nil || utf16.DecodeRune(r, rune(low)) == utf8.RuneError {
								return ""
							}
							r = utf16.DecodeRune(r, rune(low))
							i += 6
						}
						token.WriteRune(r)
						i += 5
						continue
					}
				}
				return ""
			case '_':
				// A class/package separator followed by an escaped identifier
				// starts __0 or __1 too. Overload descriptors start with a JVM
				// type code (or another underscore for an encoded array).
				if i+2 < len(value) && value[i+2] >= '0' && value[i+2] <= '3' {
					break
				}
				parts = append(parts, token.String())
				return nativeJNIClassParts(parts)
			}
		}
		parts = append(parts, token.String())
		token.Reset()
	}
	parts = append(parts, token.String())
	return nativeJNIClassParts(parts)
}

func nativeJNIClassParts(parts []string) string {
	if len(parts) < 2 {
		return ""
	}
	for _, part := range parts {
		if part == "" || strings.ContainsAny(part, "/;[ .\t\r\n") {
			return ""
		}
	}
	return strings.Join(parts[:len(parts)-1], ".")
}

func scanNativeContextReferences(rep *NativeScanReport, f *elf.File, data []byte) {
	refs, limited := nativeELFContextReferences(f, data)
	groups := make(map[string][]string)
	contextGroups := make(map[string][]NativeContextReference)
	for _, ref := range refs {
		detail := fmt.Sprintf("%s file_offset=0x%x; full_string=%q", ref.Section, ref.Offset, ref.Value)
		if !ref.CompleteCString {
			detail = fmt.Sprintf("%s file_offset=0x%x; null-terminated printable suffix=%q; starting string boundary unknown", ref.Section, ref.Offset, ref.Value)
		}
		if ref.Kind == "brand_reference" && strings.HasPrefix(ref.Value, "Java_") {
			detail += "; context=JNI namespace attribution; wallet targeting is not established"
		}
		if len(ref.Previews) > 0 {
			var previews []string
			for _, preview := range ref.Previews {
				previews = append(previews, fmt.Sprintf("%s preview_file_offset=0x%x; preview=±32 bytes around match; raw_string_offset=0x%x; raw_string_bytes=%d; matched=%q; excerpt=%q", ref.Section, preview.Offset, ref.Offset, len(ref.Value), strings.Join(preview.Matches, ", "), preview.Value))
			}
			detail = strings.Join(previews, "\n")
		}
		groups[ref.Kind] = append(groups[ref.Kind], detail)
		contextGroups[ref.Kind] = append(contextGroups[ref.Kind], ref)
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, kind := range keys {
		finding := mkFinding(kind, "inventory", "info", "Native contextual references: "+strings.ReplaceAll(kind, "_", " "),
			"Targeted strings from ELF data sections provide static context. Long concatenated literals are displayed as labeled match previews; the extractor retains the complete original string. String presence does not establish execution, C2, wallet targeting or malicious intent.")
		finding.Evidence = strings.Join(groups[kind], "\n")
		finding.ContextReferences = contextGroups[kind]
		rep.Findings = append(rep.Findings, finding)
	}
	if limited {
		rep.Findings = append(rep.Findings, mkFinding("context_coverage_limited", "inventory", "info", "Native context extraction coverage limit",
			"Context extraction is bounded to 32 MiB of section data, 16 strings per category, 64 KiB per complete string, 128 previews per string and 192 KiB of retained raw strings. Build paths are selected in priority order: user projects, local sources, dependency registry, compiler sources. Oversized strings and unavailable section ranges are omitted; display previews are labeled explicitly."))
	}
}
