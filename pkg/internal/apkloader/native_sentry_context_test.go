package apkloader

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkzip"
)

// Real dynamic-symbol entries distinguish the SDK implementation from a
// consumer, non-function metadata and a binary carrying copied JNI strings.
func nativeSentryFixture(t *testing.T, mode string) []byte {
	t.Helper()
	names := []string{sentryBreadcrumbExport, sentryModuleListExport, "ptrace", "mprotect", "execve", "IsDebuggerPresent"}
	if mode == "single" {
		names[1] = "unrelated_export"
	}
	data := nativeFDExecutionELF(names, true)
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	symbolOffset := int(f.Section(".dynsym").Offset)
	f.Close()
	for i := range names {
		symbol := data[symbolOffset+(i+1)*16:]
		if i >= 2 || mode == "undefined" {
			binary.LittleEndian.PutUint16(symbol[14:], 0)
		}
		if i < 2 {
			switch mode {
			case "object":
				symbol[12] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_OBJECT)
			case "local":
				symbol[12] = byte(elf.STB_LOCAL)<<4 | byte(elf.STT_FUNC)
			case "hidden":
				symbol[13] = byte(elf.STV_HIDDEN)
			}
		}
	}
	return data
}

func TestSentryNDKTracingRequiresDefinedPublicJNIExports(t *testing.T) {
	for _, mode := range []string{"defined", "undefined", "single", "object", "local", "hidden", "raw"} {
		t.Run(mode, func(t *testing.T) {
			data := nativeSentryFixture(t, mode)
			if mode == "raw" {
				data = nativeELFFixture(nil, []byte(sentryBreadcrumbExport+"\x00"+sentryModuleListExport+"\x00ptrace\x00"))
			}
			report, ok := AnalyzeNativeGo(data)
			if !ok || report.Verdict == "parse-error" {
				t.Fatalf("invalid ELF fixture: %+v", report)
			}
			ptrace := 0
			for _, item := range report.Findings {
				switch item.ID {
				case "import-ptrace", "str-ptrace":
					ptrace++
					if mode == "defined" {
						if item.Severity != "info" || item.Assessment != "inventory" || !strings.HasPrefix(item.Title, "Sentry NDK") || !strings.Contains(item.Evidence, sentryBreadcrumbExport) {
							t.Errorf("SDK tracing overclaimed or lost its identity: %+v", item)
						}
					} else if item.Severity != "medium" {
						t.Errorf("unverified SDK identity hid ptrace: %+v", item)
					}
				case "import-mprotect":
					if item.Severity != "medium" {
						t.Errorf("independent memory-protection capability hidden: %+v", item)
					}
				case "import-execve":
					if item.Severity != "high" {
						t.Errorf("independent execution capability hidden: %+v", item)
					}
				}
			}
			if ptrace == 0 {
				t.Fatal("ptrace evidence was discarded")
			}
			points := DetectNativeCrackPoints(data, "renamed.so")
			var tracing, independent bool
			for _, point := range points {
				tracing = tracing || point.Method == "ptrace"
				independent = independent || point.Method == "IsDebuggerPresent"
			}
			if tracing == (mode == "defined") {
				t.Errorf("SDK tracing crack-point context mismatch: %+v", points)
			}
			if mode != "raw" && !independent {
				t.Errorf("unrelated crack-point candidate suppressed: %+v", points)
			}
		})
	}
}

func TestSentryNDKTracingContextSurvivesNativeMerge(t *testing.T) {
	data := nativeSentryFixture(t, "defined")
	report := &NativeScanReport{Score: 42, Verdict: "suspicious", Findings: []NativeFinding{
		mkFinding("anti-debug-ptrace", "anti-analysis", "medium", "ptrace anti-debug", "assumed PTRACE_TRACEME"),
		mkFinding("str-ptrace", "anti-debug", "medium", "ptrace reference", "ptrace"),
		mkFinding("ptrace-verified-self-attach", "behavior", "high", "Observed self-attach", "verified PTRACE_TRACEME call"),
	}}
	corroborating, _ := AnalyzeNativeGo(data)
	enrichNativeReport(report, corroborating)
	refineNativePostMerge(report, data)
	for _, item := range report.Findings {
		switch item.ID {
		case "anti-debug-ptrace", "import-ptrace", "str-ptrace":
			if item.Severity != "info" || item.Assessment != "inventory" || strings.Contains(item.Description, "assumed PTRACE_TRACEME") {
				t.Errorf("primary import guess survived merge: %+v", item)
			}
		case "ptrace-verified-self-attach":
			if item.Severity != "high" {
				t.Errorf("verified behavior was suppressed: %+v", item)
			}
		}
	}
	if report.Score != 42 || report.Verdict != "suspicious" {
		t.Fatal("SDK context altered the primary engine's score")
	}
}

func TestSentryNDKRenamedCAPIRequiresCoherentDefinedExports(t *testing.T) {
	for _, mode := range []string{"defined", "incomplete", "mixed-prefix", "undefined", "raw"} {
		t.Run(mode, func(t *testing.T) {
			var names []string
			for _, suffix := range []string{"_add_breadcrumb", "_capture_minidump", "_options_set_dsn", "_options_set_crashpad_wait_for_upload", "_capture_event", "_sdk_version"} {
				names = append(names, "renamed"+suffix)
			}
			switch mode {
			case "incomplete":
				names = names[:len(names)-1]
			case "mixed-prefix":
				names[1] = "other_capture_minidump"
			}
			names = append(names, "ptrace")
			data := nativeFDExecutionELF(names, mode != "undefined")
			if mode == "raw" {
				data = nativeELFFixture(nil, []byte(strings.Join(names, "\x00")+"\x00"))
			}
			f, err := elf.NewFile(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			syms, _ := f.DynamicSymbols()
			report := &NativeScanReport{Findings: []NativeFinding{mkFinding("anti-debug-ptrace", "anti-analysis", "medium", "ptrace", "ptrace import")}}
			refineELFFrameworkImports(report, f)
			f.Close()
			identified := nativeSentryNDKExports(syms)
			if identified != (mode == "defined") || (report.Findings[0].Assessment == "inventory") != identified {
				t.Fatalf("renamed C API context mismatch: identified=%v, %+v", identified, report.Findings)
			}
			var gate bool
			for _, point := range DetectNativeCrackPoints(data, "arbitrary.so") {
				gate = gate || point.Method == "ptrace"
			}
			if gate == identified {
				t.Fatalf("C API context did not reach crack-point detection: %+v", report.Findings)
			}
		})
	}
}

func TestSentryNDKRenamedLocalAPK(t *testing.T) {
	sample := filepath.Join("..", "..", "..", "viruses", "8b5d8e9233e06451ba1bcee8d24d2edec0d332877a24fe6750e86ef94a2256e8.apk")
	if _, err := os.Stat(sample); os.IsNotExist(err) {
		t.Skip("local APK fixture unavailable")
	}
	archive, err := apkzip.OpenReader(sample)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	checked := 0
	for _, entry := range archive.File {
		if !strings.HasSuffix(entry.Name, "/libq5uZWT.so") {
			continue
		}
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		f, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		syms, err := f.DynamicSymbols()
		f.Close()
		if err != nil || !nativeSentryNDKExports(syms) {
			t.Fatalf("renamed Sentry implementation not identified: %s, %v", entry.Name, err)
		}
		report, _ := AnalyzeNativeGo(data)
		var retained bool
		for _, item := range report.Findings {
			if item.ID == "import-ptrace" || item.ID == "str-ptrace" {
				retained = true
				if item.Severity != "info" || item.Assessment != "inventory" {
					t.Errorf("%s SDK tracing overclaimed: %+v", entry.Name, item)
				}
			}
		}
		if !retained {
			t.Fatalf("ptrace fact missing: %s", entry.Name)
		}
		for _, point := range DetectNativeCrackPoints(data, entry.Name) {
			if point.Method == "ptrace" {
				t.Errorf("Sentry import became a protection gate: %+v", point)
			}
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("renamed Sentry library missing from local APK")
	}
	t.Logf("checked %d renamed Sentry ABI copies", checked)
}
