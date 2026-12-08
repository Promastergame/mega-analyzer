package apkloader

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeDescriptorExecutionImportCapabilities(t *testing.T) {
	for _, api := range []string{"fexecve", "execveat"} {
		t.Run(api, func(t *testing.T) {
			report := &NativeScanReport{}
			scanNativeImports(report, []string{api, api + "@LIBC", api + "@@GLIBC_2.34", api + ":libc.so", "recv", "write"})
			finalizeNativeReport(report)
			if report.Score != 40 || report.Verdict != "suspicious" {
				t.Fatalf("descriptor execution capability score=%d verdict=%s; want 40/suspicious", report.Score, report.Verdict)
			}
			if len(report.Findings) != 2 {
				t.Fatalf("versioned duplicate APIs counted repeatedly: %+v", report.Findings)
			}
			for _, finding := range report.Findings {
				if finding.Assessment != "capability" || finding.Severity != "high" {
					t.Errorf("co-import capability mislabeled as behavior: %+v", finding)
				}
				if finding.ID == "network-fd-execution-imports" {
					if !strings.Contains(finding.Description, "data flow are not established") || !strings.Contains(finding.Evidence, "no call-site or data-flow proof") {
						t.Errorf("import correlation lacks its evidence boundary: %+v", finding)
					}
					if api == "execveat" && !strings.Contains(finding.Description, "flags, including AT_EMPTY_PATH, have not been recovered") {
						t.Error("execveat path/descriptor ambiguity was hidden")
					}
				}
			}
		})
	}
}

func TestNativeDescriptorExecutionRequiresIndependentImportGroups(t *testing.T) {
	cases := []struct {
		name    string
		imports []string
		score   uint32
	}{
		{"network-only", []string{"socket", "connect", "recv", "write", "syscall"}, 0},
		{"memory-file-only", []string{"memfd_create", "socket", "connect", "recv", "write"}, 0},
		{"execution-only", []string{"fexecve"}, 20},
		{"no-write", []string{"fexecve", "recv", "socket", "connect"}, 20},
		{"no-receive", []string{"execveat", "write", "socket", "connect", "syscall"}, 20},
		{"generic-read", []string{"fexecve", "read", "write", "socket", "connect"}, 20},
		{"path-execution", []string{"execve", "recv", "write", "socket", "connect"}, 20},
		{"not-exact-api", []string{"fake_fexecve", "recv", "write", "syscall"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := &NativeScanReport{}
			scanNativeImports(report, tc.imports)
			finalizeNativeReport(report)
			if nativeReportHasID(report, "network-fd-execution-imports") || report.Score != tc.score {
				t.Fatalf("partial import set became a network execution correlation: score=%d findings=%+v", report.Score, report.Findings)
			}
			for _, finding := range report.Findings {
				if finding.ID == "import-memfd_create" && (finding.Assessment != "inventory" || finding.Severity != "info") {
					t.Errorf("memory-backed file import implies execution: %+v", finding)
				}
			}
		})
	}
}

// A minimal ARM32 ELF with a real dynamic symbol table. The symbols can be
// undefined imports or defined functions, so tests exercise the parser's
// distinction instead of treating raw symbol-name strings as imports.
func nativeFDExecutionELF(imports []string, defined bool) []byte {
	data := make([]byte, 256)
	copy(data, []byte{0x7f, 'E', 'L', 'F', 1, 1, 1})
	order := binary.LittleEndian
	order.PutUint16(data[16:], uint16(elf.ET_DYN))
	order.PutUint16(data[18:], uint16(elf.EM_ARM))
	order.PutUint32(data[20:], 1)
	order.PutUint32(data[28:], 52)
	order.PutUint16(data[40:], 52)
	order.PutUint16(data[42:], 32)
	order.PutUint16(data[44:], 2)
	order.PutUint16(data[46:], 40)
	order.PutUint16(data[48:], 4)
	order.PutUint16(data[50:], 3)
	order.PutUint32(data[52:], uint32(elf.PT_LOAD))
	order.PutUint32(data[60:], 0x10000)
	order.PutUint32(data[76:], uint32(elf.PF_R|elf.PF_X))
	order.PutUint32(data[80:], 4096)
	order.PutUint32(data[84:], uint32(elf.PT_GNU_STACK))
	order.PutUint32(data[108:], uint32(elf.PF_R|elf.PF_W))

	strs := []byte{0}
	nameOffsets := make([]uint32, len(imports))
	for i, name := range imports {
		nameOffsets[i] = uint32(len(strs))
		strs = append(strs, name...)
		strs = append(strs, 0)
	}
	strOff := len(data)
	data = append(data, strs...)
	for len(data)%4 != 0 {
		data = append(data, 0)
	}
	symOff := len(data)
	data = append(data, make([]byte, (len(imports)+1)*16)...)
	for i, offset := range nameOffsets {
		sym := data[symOff+(i+1)*16:]
		order.PutUint32(sym, offset)
		sym[12] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC)
		if defined {
			order.PutUint32(sym[4:], 0x10000)
			order.PutUint16(sym[14:], 1)
		}
	}
	sectionNames := []byte("\x00.dynstr\x00.dynsym\x00.shstrtab\x00")
	namesOff := len(data)
	data = append(data, sectionNames...)
	for len(data)%4 != 0 {
		data = append(data, 0)
	}
	sectionsOff := len(data)
	data = append(data, make([]byte, 4*40)...)
	section := func(i int, name uint32, typ elf.SectionType, offset, size int) {
		s := data[sectionsOff+i*40:]
		order.PutUint32(s, name)
		order.PutUint32(s[4:], uint32(typ))
		order.PutUint32(s[16:], uint32(offset))
		order.PutUint32(s[20:], uint32(size))
		order.PutUint32(s[32:], 4)
	}
	section(1, 1, elf.SHT_STRTAB, strOff, len(strs))
	section(2, 9, elf.SHT_DYNSYM, symOff, (len(imports)+1)*16)
	section(3, 17, elf.SHT_STRTAB, namesOff, len(sectionNames))
	symbolSection := data[sectionsOff+2*40:]
	order.PutUint32(symbolSection[24:], 1)
	order.PutUint32(symbolSection[28:], 1)
	order.PutUint32(symbolSection[36:], 16)
	order.PutUint32(data[32:], uint32(sectionsOff))
	order.PutUint32(data[68:], uint32(len(data)))
	order.PutUint32(data[72:], uint32(len(data)))
	return data
}

func TestNativeARMDescriptorExecutionELFIntegration(t *testing.T) {
	for _, api := range []string{"fexecve", "execveat"} {
		t.Run(api, func(t *testing.T) {
			data := nativeFDExecutionELF([]string{"socket", "connect", "syscall", "recv", "write", api}, false)
			// No hash, payload marker, address or process-name signature is
			// necessary. Renaming the same image cannot affect the finding.
			for _, name := range []string{"network-worker.elf", "renamed.payload"} {
				path := filepath.Join(t.TempDir(), name)
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				read, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				report, ok := AnalyzeNativeGo(read)
				if !ok || report.TargetArch != "arm" || report.Verdict != "suspicious" || report.Score != 40 {
					t.Fatalf("ARM32 descriptor execution not surfaced: %+v", report)
				}
				if !nativeReportHasID(report, "import-"+api) || !nativeReportHasID(report, "network-fd-execution-imports") {
					t.Fatalf("missing execution capabilities: %+v", report.Findings)
				}
			}
		})
	}
}

func TestNativeDescriptorExecutionELFDoesNotTreatDefinedSymbolsAsImports(t *testing.T) {
	for _, defined := range []bool{false, true} {
		imports := []string{"socket", "connect", "recv", "write", "syscall"}
		if defined {
			imports = append(imports, "fexecve", "execveat")
		}
		report, ok := AnalyzeNativeGo(nativeFDExecutionELF(imports, defined))
		if !ok || report.Score != 0 || nativeReportHasID(report, "network-fd-execution-imports") || nativeReportHasID(report, "import-fexecve") || nativeReportHasID(report, "import-execveat") {
			t.Fatalf("network-only/defined symbols became execution imports (defined=%t): %+v", defined, report)
		}
	}
	stringsOnly, _ := AnalyzeNativeGo(nativeELFFixture(nil, []byte("fexecve\x00recv\x00write\x00syscall\x00")))
	if nativeReportHasID(stringsOnly, "network-fd-execution-imports") || nativeReportHasID(stringsOnly, "import-fexecve") {
		t.Fatal("raw API-name strings became execution imports")
	}
}

func TestNativeDescriptorExecutionLocalELFSample(t *testing.T) {
	path := filepath.Join("..", "..", "..", "viruses", "080868ec6af8c58ae2c876a3f5bc3356d7fb480dd34df98ce978dbe18c160d34.elf")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Skip("local ARM32 ELF fixture unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	report, ok := AnalyzeNativeGo(data)
	if !ok || report.Score < 25 || report.Verdict == "clean" || report.Verdict == "no-risk-indicators" || !nativeReportHasID(report, "import-fexecve") || !nativeReportHasID(report, "network-fd-execution-imports") {
		t.Fatalf("local descriptor execution capability lost: %+v", report)
	}
}
