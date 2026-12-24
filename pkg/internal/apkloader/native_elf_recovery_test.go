package apkloader

import (
	"archive/zip"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func nativeELFFixture(symbolStrings, rodata []byte) []byte {
	data := make([]byte, 256)
	copy(data, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	order := binary.LittleEndian
	order.PutUint16(data[16:], uint16(elf.ET_EXEC))
	order.PutUint16(data[18:], uint16(elf.EM_AARCH64))
	order.PutUint32(data[20:], 1)
	order.PutUint64(data[24:], 0x400080)
	order.PutUint64(data[32:], 64)
	order.PutUint16(data[52:], 64)
	order.PutUint16(data[54:], 56)
	order.PutUint16(data[56:], 1)
	order.PutUint32(data[64:], uint32(elf.PT_LOAD))
	order.PutUint32(data[68:], uint32(elf.PF_R|elf.PF_X))
	order.PutUint64(data[80:], 0x400000)
	order.PutUint64(data[112:], 4096)
	dynOff := len(data)
	data = append(data, symbolStrings...)
	roOff := len(data)
	data = append(data, rodata...)
	nameOff := len(data)
	names := []byte("\x00.dynstr\x00.rodata\x00.shstrtab\x00")
	data = append(data, names...)
	for len(data)%8 != 0 {
		data = append(data, 0)
	}
	shOff := len(data)
	data = append(data, make([]byte, 4*64)...)
	order.PutUint64(data[40:], uint64(shOff))
	order.PutUint16(data[58:], 64)
	order.PutUint16(data[60:], 4)
	order.PutUint16(data[62:], 3)
	section := func(i int, name, typ uint32, off, size int) {
		h := data[shOff+i*64:]
		order.PutUint32(h, name)
		order.PutUint32(h[4:], typ)
		order.PutUint64(h[24:], uint64(off))
		order.PutUint64(h[32:], uint64(size))
	}
	section(1, 1, uint32(elf.SHT_STRTAB), dynOff, len(symbolStrings))
	section(2, 9, uint32(elf.SHT_PROGBITS), roOff, len(rodata))
	section(3, 17, uint32(elf.SHT_STRTAB), nameOff, len(names))
	order.PutUint64(data[96:], uint64(len(data)))
	order.PutUint64(data[104:], uint64(len(data)))
	return data
}

func nativeReportHasID(rep *NativeScanReport, id string) bool {
	for _, f := range rep.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestELFDamagedSectionNamesStillScanLoadableImage(t *testing.T) {
	data := nativeELFFixture(nil, []byte("/system/bin/su\x00"))
	shoff := binary.LittleEndian.Uint64(data[40:48])
	binary.LittleEndian.PutUint32(data[shoff+64:], 99999)
	before := append([]byte(nil), data...)
	rep, ok := AnalyzeNativeGo(data)
	if !ok || rep.Verdict == "parse-error" || rep.TargetArch != "arm64" {
		t.Fatalf("loadable ELF not recovered: %+v", rep)
	}
	if !nativeReportHasID(rep, "elf-sections-unavailable") || !nativeReportHasID(rep, "str-/system/bin/su") || !nativeReportHasID(rep, "elf-executable") {
		t.Fatalf("missing partial coverage or content evidence: %+v", rep.Findings)
	}
	if rep.Hardening.StackCanary != nil || rep.Hardening.FortifySource != nil || rep.Hardening.Stripped != nil || nativeReportHasID(rep, "no-canary") {
		t.Fatalf("unavailable section metadata treated as missing mitigation: %+v", rep.Hardening)
	}
	if !bytes.Equal(data, before) {
		t.Fatal("ELF recovery modified source bytes")
	}
	// Removing section metadata must not make an out-of-file load segment valid.
	binary.LittleEndian.PutUint64(data[96:], uint64(len(data)+100))
	rep, _ = AnalyzeNativeGo(data)
	if rep.Verdict != "parse-error" {
		t.Fatalf("invalid segment accepted by fallback: %+v", rep)
	}
}

func TestLibcxxRuntimeNoiseIsCoalescedButIndependentCapabilitiesRemain(t *testing.T) {
	archive, err := zip.OpenReader(filepath.Join("..", "..", "..", "viruses", "ecdd92123fbe0f566c88b94965e26203c9fd99ef62c9316beede94f212cd0c25.apk"))
	if err != nil {
		t.Skip("local APK fixture unavailable")
	}
	defer archive.Close()
	for _, entry := range archive.File {
		if !strings.HasSuffix(strings.ToLower(entry.Name), "/libc++_shared.so") {
			continue
		}
		reader, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}

		report := &NativeScanReport{Findings: []NativeFinding{
			mkFinding("import-syscall", "import", "info", "Raw syscall import", "syscall is imported"),
			mkFinding("str-/data/local/tmp", "inventory", "info", "Temporary path", "path string reference"),
			mkFinding("no-canary", "inventory", "info", "C stack-canary symbol not observed", "not present"),
			mkFinding("entropy-elevated", "inventory", "info", "Whole-file entropy measurement", "entropy only"),
			mkFinding("import-execve", "import", "high", "Process execution via execve()", "execve import"),
			mkFinding("str-frida", "anti-analysis", "high", "Frida instrumentation reference", "frida string"),
		}}
		refineLibcxxRuntimeInventory(report, entry.Name, data)
		for _, id := range []string{"import-syscall", "str-/data/local/tmp", "no-canary", "entropy-elevated"} {
			if nativeReportHasID(report, id) {
				t.Errorf("routine libc++ property %s remained a separate finding", id)
			}
		}
		if !nativeReportHasID(report, "ndk-libcxx-routine-inventory") {
			t.Fatal("coalesced standard-runtime inventory missing")
		}
		if !nativeReportHasID(report, "import-execve") || !nativeReportHasID(report, "str-frida") {
			t.Fatalf("independent native capabilities were hidden: %+v", report.Findings)
		}
		return
	}
	t.Skip("local APK has no libc++_shared.so fixture")
}

func TestELFExecutableRoleUsesHeader(t *testing.T) {
	data := nativeELFFixture(nil, nil)
	rep, _ := AnalyzeNativeGo(data)
	if !nativeReportHasID(rep, "elf-executable") {
		t.Fatal("ET_EXEC role missing")
	}
	binary.LittleEndian.PutUint16(data[16:], uint16(elf.ET_DYN))
	rep, _ = AnalyzeNativeGo(data)
	if nativeReportHasID(rep, "elf-executable") {
		t.Fatal("ordinary shared object called executable")
	}
	binary.LittleEndian.PutUint16(data[56:], 2)
	binary.LittleEndian.PutUint32(data[120:], uint32(elf.PT_INTERP))
	binary.LittleEndian.PutUint64(data[128:], 200)
	binary.LittleEndian.PutUint64(data[152:], 19)
	copy(data[200:], "/system/bin/linker64\x00")
	rep, _ = AnalyzeNativeGo(data)
	if !nativeReportHasID(rep, "elf-executable") {
		t.Fatal("PIE with interpreter lost executable role")
	}
}

func TestNativeSecretsSkipLinkerNamesRetainDataCredentials(t *testing.T) {
	const metadataCredential = "AKIA1B2C3D4E5F6G7H8J"
	const credential = "AKIA9J8H7G6F5E4D3C2B"
	data := nativeELFFixture([]byte("EVP_marshal_private_key\x00github.com/example/oauth.Token\x00"+metadataCredential+"\x00"), []byte(credential+"\x00"))
	found := make(map[string]bool)
	for _, hit := range NativeSecretFindings(data, "libconscrypt_jni.so", true, false) {
		if hit.PayloadFull != metadataCredential && hit.PayloadFull != credential {
			t.Fatalf("API/package symbol classified as secret: %+v", hit)
		}
		found[hit.PayloadFull] = true
	}
	if !found[metadataCredential] || !found[credential] {
		t.Fatalf("provider credential suppressed by section/library metadata: %v", found)
	}
}

func TestGoProtectionLiteralsSurviveMetadataFiltering(t *testing.T) {
	markers := []string{"kernelsu", "zygisk", "apatch", "adb_enabled", "supersu", "pt_deny_attach"}
	data := "Go build ID: fixture\x00runtime.main\x00runtime.checkSum\x00crypto/x509.CheckSignature\x00"
	for _, marker := range markers {
		data += marker + "\x00runtime." + marker + "\x00prefix_" + marker + "suffix\x00"
	}
	seen := make(map[string]bool)
	for _, point := range DetectNativeCrackPoints([]byte(data), "libsample.so") {
		seen[point.Method] = true
		if strings.HasPrefix(point.Method, "runtime.") || strings.HasPrefix(point.Method, "prefix_") || strings.Contains(point.Method, "CheckSignature") {
			t.Errorf("metadata identifier became protection literal: %+v", point)
		}
	}
	for _, marker := range markers {
		if !seen[marker] {
			t.Errorf("strong protection literal %s lost", marker)
		}
	}
}

func TestGoMetadataIdentifiersAreNotProtectionOrSecrets(t *testing.T) {
	data := []byte("Go build ID: fixture\x00runtime.main\x00runtime.StopTrace\x00crypto/x509.CheckSignature\x00main.handleCheckAccessibilityService\x00github.com/example/oauth.Token\x00/system/bin/su\x00ptrace\x00AKIA1B2C3D4E5F6G7H8J\x00")
	for _, point := range DetectNativeCrackPoints(data, "liblocal-service.so") {
		if nativeGoSymbolName(point.Method) {
			t.Fatalf("Go identifier became protection gate: %+v", point)
		}
	}
	found := false
	for _, hit := range NativeSecretFindings(data, "liblocal-service.so", true, false) {
		if nativeGoSymbolName(hit.PayloadFull) {
			t.Fatalf("Go identifier became secret: %+v", hit)
		}
		found = found || hit.PayloadFull == "AKIA1B2C3D4E5F6G7H8J"
	}
	if !found {
		t.Fatal("Go metadata disabled genuine credential detection")
	}
}

func TestNativeMetadataFilterPreservesValuesAndLabels(t *testing.T) {
	for _, value := range []string{"http://control.example.net/path", "/data/local/tmp/agent.so", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature"} {
		if nativeGoSymbolName(value) {
			t.Errorf("concrete value suppressed as a Go symbol: %s", value)
		}
	}
	for _, value := range []string{"*oauth2.Token", "*[]flate.token", `json:"refresh_token,omitempty"`, "compress/flate.matchToken"} {
		if !nativeGoSymbolName(value) {
			t.Errorf("Go type/tag metadata passed as value: %s", value)
		}
	}
	noise := []byte("EVP_marshal_private_key\x00EC_KEY_get_private_key(%p)\x00INVALID_PRIVATE_KEY\x00setct-AuthTokenTBS\x00AKIA1B2C3D4E5F6G7H8J\x00")
	hits := NativeSecretFindings(noise, "crypto.so", true, false)
	if len(hits) != 1 || hits[0].PayloadFull != "AKIA1B2C3D4E5F6G7H8J" {
		t.Fatalf("API/error names mixed with credentials: %+v", hits)
	}
}

func TestNativeTraceAndOnionRequireActualTokens(t *testing.T) {
	rep := &NativeScanReport{}
	scanNativeStrings(rep, []string{"runtime.pTraceState", "mheaptrace", "httptrace", "socks Locked onion", "a.onion.invalid"})
	if nativeReportHasID(rep, "str-ptrace") || nativeReportHasID(rep, "str-.onion") {
		t.Fatalf("runtime/proxy symbols attributed as anti-debug/Tor: %+v", rep.Findings)
	}
	scanNativeStrings(rep, []string{"ptrace", "http://" + strings.Repeat("a", 56) + ".onion/"})
	if !nativeReportHasID(rep, "str-ptrace") || !nativeReportHasID(rep, "str-.onion") {
		t.Fatalf("actual ptrace/onion reference missed: %+v", rep.Findings)
	}
}

func TestNativeComponentEvidenceRequiresCorroboration(t *testing.T) {
	data := nativeELFFixture(nil, []byte("github.com/fatedier/frp\x00"))
	rep, _ := AnalyzeNativeGo(data)
	if nativeReportHasID(rep, "go-frpc") {
		t.Fatal("module name alone attributed as frpc client")
	}
	data = nativeELFFixture(nil, []byte("github.com/fatedier/frp/cmd/frpc\x00github.com/gorilla/websocket\x00github.com/creack/pty\x00main.autoHideDeveloperWhenReady\x00"))
	rep, _ = AnalyzeNativeGo(data)
	if !nativeReportHasID(rep, "go-frpc") || !nativeReportHasID(rep, "native-remote-control") {
		t.Fatalf("corroborated components not attributed: %+v", rep.Findings)
	}
	for _, test := range []struct{ id, partial, complete string }{
		{"native-guardian", "guardian: child process", "guardian: child process\x00.guardian_lock\x00onProcessDied"},
		{"shadowhook-component", "shadowhook_init", "shadowhook_init\x00shadowhook_hook_sym_name"},
		{"spake2-component", "io/github/muntashirakon/crypto/spake2/Spake2Context", "io/github/muntashirakon/crypto/spake2/Spake2Context\x00Couldn't create SPAKE2 context"},
	} {
		rep, _ = AnalyzeNativeGo(nativeELFFixture(nil, []byte(test.partial)))
		if nativeReportHasID(rep, test.id) {
			t.Errorf("%s attributed from one marker", test.id)
		}
		rep, _ = AnalyzeNativeGo(nativeELFFixture(nil, []byte(test.complete)))
		if !nativeReportHasID(rep, test.id) {
			t.Errorf("%s corroborating markers missed", test.id)
		}
	}
}

func TestGoFRPCETExecIsHighButOrdinaryLibraryRemainsMedium(t *testing.T) {
	data := nativeELFFixture(nil, []byte("github.com/fatedier/frp/cmd/frpc\x00client.Service\x00"))
	rep, ok := AnalyzeNativeGo(data)
	if !ok {
		t.Fatal("ET_EXEC fixture was not recognized")
	}
	var got *NativeFinding
	for i := range rep.Findings {
		if rep.Findings[i].ID == "go-frpc" {
			got = &rep.Findings[i]
			break
		}
	}
	if got == nil || got.Severity != "high" {
		t.Fatalf("ET_EXEC FRP client must be high, got %+v", got)
	}

	// Change only the ELF file type to ET_DYN; the same corroborated markers
	// describe a normal shared object and keep the bounded medium severity.
	dyn := append([]byte(nil), data...)
	binary.LittleEndian.PutUint16(dyn[16:], uint16(elf.ET_DYN))
	rep, ok = AnalyzeNativeGo(dyn)
	if !ok {
		t.Fatal("ET_DYN fixture was not recognized")
	}
	got = nil
	for i := range rep.Findings {
		if rep.Findings[i].ID == "go-frpc" {
			got = &rep.Findings[i]
			break
		}
	}
	if got == nil || got.Severity != "medium" {
		t.Fatalf("ET_DYN FRP library must remain medium, got %+v", got)
	}
}
