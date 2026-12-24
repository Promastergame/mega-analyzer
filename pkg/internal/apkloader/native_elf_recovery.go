package apkloader

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

var nativeOnionHost = regexp.MustCompile(`(^|[^a-z0-9])([a-z2-7]{16}|[a-z2-7]{56})\.onion($|[^a-z0-9.\-])`)
var nativeQualifiedGoName = regexp.MustCompile(`^(?:\*|\[[0-9]*\])*[a-z][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$`)
var nativeCryptoErrorName = regexp.MustCompile(`^[A-Z]+(?:_[A-Z0-9]+)+$`)

// A loader needs program headers, not section names. Retry a damaged section
// table using only the original, bounds-checked load segments. The original
// bytes remain untouched and no missing section information is invented.
func openNativeELF(data []byte) (*elf.File, bool, error) {
	f, originalErr := elf.NewFile(bytes.NewReader(data))
	if originalErr == nil {
		return f, false, nil
	}
	if len(data) < 52 || !bytes.HasPrefix(data, []byte(elf.ELFMAG)) {
		return nil, false, originalErr
	}
	var order binary.ByteOrder
	switch data[5] {
	case 1:
		order = binary.LittleEndian
	case 2:
		order = binary.BigEndian
	default:
		return nil, false, originalErr
	}
	headerSize := 52
	if data[4] == byte(elf.ELFCLASS64) {
		headerSize = 64
	} else if data[4] != byte(elf.ELFCLASS32) {
		return nil, false, originalErr
	}
	if len(data) < headerSize {
		return nil, false, originalErr
	}
	header := append([]byte(nil), data[:headerSize]...)
	if headerSize == 64 {
		if order.Uint16(header[56:58]) == 0xffff { // extended phnum needs section zero
			return nil, false, originalErr
		}
		clear(header[40:48])
		clear(header[58:64])
	} else {
		if order.Uint16(header[44:46]) == 0xffff {
			return nil, false, originalErr
		}
		clear(header[32:36])
		clear(header[46:52])
	}
	f, err := elf.NewFile(nativeELFHeaderReader{bytes.NewReader(data), header})
	if err != nil {
		return nil, false, originalErr
	}
	load := false
	for _, p := range f.Progs {
		if p.Off > uint64(len(data)) || p.Filesz > uint64(len(data))-p.Off ||
			(p.Type == elf.PT_LOAD && p.Filesz > p.Memsz) {
			f.Close()
			return nil, false, originalErr
		}
		load = load || p.Type == elf.PT_LOAD
	}
	if !load {
		f.Close()
		return nil, false, originalErr
	}
	return f, true, nil
}

// refineLibcxxRuntimeInventory coalesces generic properties that are common
// in the Android NDK C++ runtime into one unscored observation. The APK path
// and ELF SONAME must both identify the standard runtime; malicious evidence
// in the same shared object (e.g. execve, staging or anti-analysis strings)
// remains independently visible.
func refineLibcxxRuntimeInventory(report *NativeScanReport, path string, data []byte) {
	if report == nil || !strings.EqualFold(filepath.Base(path), "libc++_shared.so") {
		return
	}
	f, _, err := openNativeELF(data)
	if err != nil {
		return
	}
	defer f.Close()
	sonames, err := f.DynString(elf.DT_SONAME)
	if err != nil || len(sonames) == 0 || !strings.EqualFold(sonames[0], "libc++_shared.so") {
		return
	}

	common := map[string]bool{
		"import-syscall":      true,
		"str-/data/local/tmp": true,
		"no-canary":           true,
		"entropy-elevated":    true,
	}
	var observations []string
	filtered := report.Findings[:0]
	for _, finding := range report.Findings {
		if !common[finding.ID] {
			filtered = append(filtered, finding)
			continue
		}
		observations = append(observations, finding.ID+": "+finding.Description)
	}
	report.Findings = filtered
	if len(observations) == 0 {
		return
	}
	report.Findings = append(report.Findings, mkFinding(
		"ndk-libcxx-routine-inventory", "inventory", "info",
		"Standard libc++_shared runtime references",
		"ELF SONAME identifies the Android NDK C++ runtime. The following unscored references are routine library contents and do not establish application behavior: "+strings.Join(observations, "; ")))
}

type nativeELFHeaderReader struct {
	*bytes.Reader
	header []byte
}

func (r nativeELFHeaderReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.Reader.ReadAt(p, off)
	if off >= 0 && off < int64(len(r.header)) {
		copy(p[:n], r.header[off:])
	}
	return n, err
}

// These are component/capability facts. A proxy, pairing primitive or hooking
// framework alone is not proof of malicious use.
func scanELFComponents(rep *NativeScanReport, f *elf.File, data []byte) {
	if elfExecutableRole(f) {
		rep.Findings = append(rep.Findings, mkFinding("elf-executable", "inventory", "info",
			"ELF executable image", fmt.Sprintf("ELF type %s with entry point %#x; executable role is independent of filename extension", f.Type, f.Entry)))
	}
	has := func(s string) bool { return bytes.Contains(data, []byte(s)) }
	if has("github.com/fatedier/frp") && (has("cmd/frpc") || has("frpc") && has("client.Service")) {
		severity := "medium"
		description := "fatedier/frp module and frpc/client markers; can establish reverse tunnels, endpoint and use require configuration analysis"
		// A Go FRP client embedded as an ET_EXEC image under a shared-object
		// name is an executable payload, rather than a normal loadable library.
		// Keep ordinary ET_DYN/ET_REL library components at medium.
		if f.Type == elf.ET_EXEC {
			severity = "high"
			description = "fatedier/frp module and frpc/client markers in an ET_EXEC image; the disguised executable can establish reverse tunnels and warrants high-priority review of its endpoint and command configuration"
		}
		rep.Findings = append(rep.Findings, mkFinding("go-frpc", "capability", severity,
			"FRP client reverse proxy component", description))
	}
	if has("github.com/gorilla/websocket") && has("github.com/creack/pty") &&
		(has("io.devicefarmer.minicap.Main") || has("main.autoHideDeveloperWhenReady")) {
		rep.Findings = append(rep.Findings, mkFinding("native-remote-control", "capability", "high",
			"Native remote shell and device-control component", "WebSocket and PTY packages together with Android minicap/developer-control markers; static capability evidence"))
	}
	guardian := has("guardian: child process") && has(".guardian_lock") && has("onProcessDied")
	if guardian {
		rep.Findings = append(rep.Findings, mkFinding("native-guardian", "capability", "medium",
			"Native process guardian component", "Guardian child-process monitoring, lockfile and process-death restart markers; persistence capability"))
		if symbols, err := f.ImportedSymbols(); err == nil {
			for _, symbol := range symbols {
				if symbol.Name == "shadowhook_init" {
					rep.Findings = append(rep.Findings, mkFinding("guardian-shadowhook-link", "capability", "info",
						"Process guardian links ShadowHook initialization", "The guardian component imports shadowhook_init; this establishes a native linkage, not the executed hook target or runtime outcome"))
					break
				}
			}
		}
	}
	if has("shadowhook_init") && (has("shadowhook_hook_sym_name") || has("shadowhook_hook_func_addr")) {
		rep.Findings = append(rep.Findings, mkFinding("shadowhook-component", "inventory", "info",
			"ByteDance ShadowHook native hooking framework", "shadowhook_init and hook entry points; framework presence does not establish a hook target"))
	}
	if has("SPAKE2_CTX_new") && has("SPAKE2_generate_msg") && has("SPAKE2_process_msg") ||
		has("io/github/muntashirakon/crypto/spake2/Spake2Context") && has("Couldn't create SPAKE2 context") {
		rep.Findings = append(rep.Findings, mkFinding("spake2-component", "inventory", "info",
			"SPAKE2 pairing cryptography component", "SPAKE2 API/JNI context markers; ADB pairing requires caller/configuration evidence"))
	}
}

func nativeReportContainsFinding(rep *NativeScanReport, id string) bool {
	for _, finding := range rep.Findings {
		if finding.ID == id {
			return true
		}
	}
	return false
}

type nativeByteRange struct{ start, end uint64 }

// These tables contain identifiers, so entropy/context guesses need stronger
// evidence here. Exact provider credentials still survive metadata placement.
func nativeSymbolStringRanges(data []byte) []nativeByteRange {
	if !bytes.HasPrefix(data, []byte(elf.ELFMAG)) {
		return nil
	}
	f, _, err := openNativeELF(data)
	if err != nil {
		return nil
	}
	defer f.Close()
	var ranges []nativeByteRange
	for _, section := range f.Sections {
		if section.Type != elf.SHT_STRTAB && section.Name != ".gopclntab" && section.Name != ".gosymtab" && section.Name != ".go.buildinfo" {
			continue
		}
		if section.Offset <= uint64(len(data)) && section.Size <= uint64(len(data))-section.Offset {
			ranges = append(ranges, nativeByteRange{section.Offset, section.Offset + section.Size})
		}
	}
	return ranges
}

func nativeOccurrenceInRanges(occ strOcc, ranges []nativeByteRange) bool {
	return nativeStringOffsetInRanges(occ.offset, ranges)
}

func nativeStringOffsetInRanges(offset int, ranges []nativeByteRange) bool {
	for _, r := range ranges {
		if uint64(offset) >= r.start && uint64(offset) < r.end {
			return true
		}
	}
	return false
}

func nativeHasGoMetadata(data []byte) bool {
	if _, err := buildinfo.Read(bytes.NewReader(data)); err == nil {
		return true
	}
	return bytes.Contains(data, []byte("\xff Go buildinf:")) ||
		bytes.Contains(data, []byte("Go build ID:")) && bytes.Contains(data, []byte("runtime.main"))
}

// A fallback for renamed/removed section tables: only structured package and
// function/type identifiers are excluded, never arbitrary alphanumeric tokens.
func nativeGoSymbolName(value string) bool {
	if strings.Contains(value, "://") || strings.HasPrefix(value, "/") {
		return false
	}
	if strings.Contains(value, `json:"`) && strings.HasSuffix(value, `"`) || strings.Contains(value, "*func(") ||
		strings.Contains(value, "*struct {") || strings.Contains(value, "*map[") || strings.Contains(value, "*map.bucket[") {
		return true
	}
	if strings.IndexAny(value, " \t\r\n=\"'") >= 0 {
		return false
	}
	v := strings.TrimPrefix(value, "*")
	if strings.HasPrefix(v, "github.com/") || strings.HasPrefix(v, "golang.org/") || strings.HasPrefix(v, "go:") || strings.HasPrefix(v, "type:") {
		return true
	}
	for _, prefix := range []string{"runtime.", "internal/", "reflect.", "sync.", "syscall.", "crypto/", "net/", "encoding/", "fmt.", "main."} {
		if strings.HasPrefix(v, prefix) {
			return true
		}
	}
	return strings.HasPrefix(value, "*") && nativeQualifiedGoName.MatchString(value) ||
		len(v) > 0 && v[0] >= 'a' && v[0] <= 'z' && !strings.Contains(v, ":") && strings.Contains(v, "/") && strings.Contains(v, ".")
}

func nativeCredentialMetadata(value string) bool {
	for _, prefix := range []string{"EC_", "EVP_", "SSL_", "X509_", "RSA_", "DSA_", "ECDSA_", "ECDH_", "OPENSSL_", "ASN1_", "PKCS", "CERT_", "setct-", "setCext-", "setAttr-", "id-regCtrl-"} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	if nativeCryptoErrorName.MatchString(value) && strings.Contains(value, "PRIVATE_KEY") {
		return true
	}
	switch value {
	case "token_binding", "token_number", "tokens_parsed", "token_available":
		return true
	}
	// Engine-runtime metadata masquerading as credentials (observed in
	// libunity.so/libil2cpp.so): source paths and identifier names that
	// merely contain the word "token" — il2cpp_*_token accessors,
	// kVK_*_token key constants, EXTRA_*_TOKEN macros, the .NET
	// PublicKeyToken field name, and ./Src/...cpp build paths. A real
	// embedded secret is a value, not a multi-segment dictionary-word
	// identifier; provider-family values never reach this gate.
	if strings.EqualFold(value, "publickeytoken") {
		return true
	}
	if strings.Contains(value, "/") {
		for _, ext := range []string{".cpp", ".cc", ".cxx", ".c", ".h", ".hh", ".hpp", ".java", ".kt", ".kts", ".cs", ".m", ".mm", ".swift", ".rs", ".go", ".py", ".js", ".ts"} {
			if strings.HasSuffix(strings.ToLower(value), ext) {
				return true
			}
		}
	}
	if isTokenIdentifierName(value) {
		return true
	}
	return false
}

// isTokenIdentifierName reports identifier-shaped names (letters, digits,
// underscores) whose final underscore segment is the word "token", with at
// least three segments - constant/function naming, not a secret value.
func isTokenIdentifierName(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	parts := strings.Split(value, "_")
	if len(parts) < 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
	}
	return strings.EqualFold(parts[len(parts)-1], "token")
}

// Go reflection tables also contain unqualified field/method names such as
// CheckSignature and Ptrace. They do not establish an executed protection.
func nativeGoProtectionString(value string) bool {
	if value == "Ptrace" {
		return false
	}
	lower := strings.ToLower(value)
	// Strong native gate literals absent from the general string-finding table.
	// Qualified identifiers (pkg.kernelsu, CheckKernelSU) are metadata; paths,
	// shell commands and standalone root/debug markers remain evidence.
	for _, marker := range []string{"pt_deny_attach", "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess", "supersu", "zygisk", "kernelsu", "apatch", "adb_enabled"} {
		if nativeLiteralToken(lower, marker) {
			return true
		}
	}
	for _, rule := range nativeStringRules {
		switch rule.cat {
		case "root", "anti-debug", "anti-analysis", "anti-emulator":
			if nativeStringRuleMatches(lower, rule.needle) {
				return true
			}
		}
	}
	return false
}

func nativeLiteralToken(value, needle string) bool {
	identifier := func(b byte) bool {
		return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' || b == '.'
	}
	for start := 0; start < len(value); {
		index := strings.Index(value[start:], needle)
		if index < 0 {
			return false
		}
		index += start
		end := index + len(needle)
		if (index == 0 || !identifier(value[index-1])) && (end == len(value) || !identifier(value[end])) {
			return true
		}
		start = index + 1
	}
	return false
}
