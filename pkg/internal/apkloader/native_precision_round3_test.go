package apkloader

import (
	"archive/zip"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nativeShadowHookExportFixture(defined bool) []byte {
	names := []byte("\x00shadowhook_init\x00shadowhook_hook_sym_name\x00")
	data := nativeELFFixture(names, nil)
	order := binary.LittleEndian
	oldSections := int(order.Uint64(data[40:]))
	symbolOffset := len(data)
	data = append(data, make([]byte, 3*24)...)
	for i, name := range []uint32{1, 17} {
		sym := data[symbolOffset+(i+1)*24:]
		order.PutUint32(sym, name)
		sym[4] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC)
		if defined {
			order.PutUint16(sym[6:], 2)
		}
	}
	newSections := len(data)
	data = append(data, data[oldSections:oldSections+4*64]...)
	data = append(data, make([]byte, 64)...)
	section := data[newSections+4*64:]
	order.PutUint32(section[4:], uint32(elf.SHT_DYNSYM))
	order.PutUint64(section[24:], uint64(symbolOffset))
	order.PutUint64(section[32:], 3*24)
	order.PutUint32(section[40:], 1) // .dynstr
	order.PutUint32(section[44:], 1)
	order.PutUint64(section[56:], 24)
	order.PutUint64(data[40:], uint64(newSections))
	order.PutUint16(data[60:], 5)
	order.PutUint64(data[96:], uint64(len(data)))
	order.PutUint64(data[104:], uint64(len(data)))
	return data
}

func TestShadowHookImportsRequireDefinedFrameworkExports(t *testing.T) {
	for _, defined := range []bool{false, true} {
		f, err := elf.NewFile(bytes.NewReader(nativeShadowHookExportFixture(defined)))
		if err != nil {
			t.Fatal(err)
		}
		report := &NativeScanReport{}
		scanNativeImports(report, []string{"mprotect", "prctl", "execve"})
		refineELFFrameworkImports(report, f)
		f.Close()
		for _, finding := range report.Findings {
			switch finding.ID {
			case "import-mprotect":
				if defined && (finding.Assessment != "inventory" || finding.Severity != "info" || strings.Contains(finding.Description, "possible self-modifying")) {
					t.Errorf("defined ShadowHook implementation overclaimed: %+v", finding)
				}
				if !defined && finding.Severity != "medium" {
					t.Errorf("consumer import hid an independent capability: %+v", finding)
				}
			case "import-prctl":
				if finding.Assessment != "inventory" || finding.Severity != "info" {
					t.Errorf("unknown prctl argument treated as anti-debug: %+v", finding)
				}
			case "import-execve":
				if finding.Severity != "high" {
					t.Error("unrelated process execution capability suppressed")
				}
			}
		}
	}
}

func TestModerateCompiledEntropyIsInventory(t *testing.T) {
	data := make([]byte, 128*256)
	for i := range data {
		data[i] = byte(i % 128) // exactly 7 bits/byte, common compiled-code range
	}
	report := &NativeScanReport{}
	addEntropyAndPacker(report, data)
	if len(report.Findings) != 1 || report.Findings[0].Assessment != "inventory" || report.Findings[0].Category != "inventory" || report.Findings[0].Severity != "info" {
		t.Fatalf("moderate entropy became packing capability: %+v", report.Findings)
	}
	// Concrete packer markers still receive their own finding.
	addEntropyAndPacker(report, []byte("UPX!"))
	if !nativeReportHasID(report, "packer-upx") {
		t.Fatal("concrete packer marker was suppressed")
	}
}

func TestNativeMergePreservesFrameworkContextWithoutHidingOtherCapabilities(t *testing.T) {
	for _, defined := range []bool{false, true} {
		data := nativeShadowHookExportFixture(defined)
		primary := &NativeScanReport{Score: 42, Verdict: "suspicious", Findings: []NativeFinding{
			mkFinding("kernel-prctl", "anti-debug", "medium", "old prctl guess", "PR_SET_DUMPABLE"),
			mkFinding("dynamic-code-mprotect", "dynamic-code", "medium", "old mprotect guess", "possible packer"),
			mkFinding("combo-mprotect-rwx", "dynamic-code", "medium", "old combo guess", "textbook packer"),
			mkFinding("self-modify-primitives", "dynamic-code", "medium", "old rewrite guess", "import pair"),
			mkFinding("import-execve", "import", "high", "execve", "execve imported"),
			mkFinding("observed-rwx-write", "behavior", "high", "Observed executable write", "instrumented call site"),
		}}
		corroborating, _ := AnalyzeNativeGo(data)
		enrichNativeReport(primary, corroborating)
		refineNativePostMerge(primary, data)
		for _, finding := range primary.Findings {
			switch finding.ID {
			case "import-prctl", "kernel-prctl":
				if finding.Severity != "info" || finding.Assessment != "inventory" || finding.Title != "Process control import" {
					t.Errorf("primary prctl guess survived merge: %+v", finding)
				}
			case "import-mprotect", "dynamic-code-mprotect", "combo-mprotect-rwx", "self-modify-primitives":
				if defined && (finding.Severity != "info" || finding.Assessment != "inventory") {
					t.Errorf("primary framework import heuristic survived merge: %+v", finding)
				}
				if !defined && finding.Severity != "medium" {
					t.Errorf("framework consumer concealed capability: %+v", finding)
				}
			case "import-execve", "observed-rwx-write":
				if finding.Severity != "high" {
					t.Errorf("independent execution/write evidence suppressed: %+v", finding)
				}
			}
		}
		if primary.Score != 42 || primary.Verdict != "suspicious" {
			t.Fatal("context refinement changed the primary engine's score scale")
		}
	}
}

func TestArtifactHeuristicsDeduplicateOnlyEmittedNativeReferences(t *testing.T) {
	target := filepath.Join(t.TempDir(), "libagent.so")
	data := nativeELFFixture(nil, []byte("pm install\x00/system/bin/sh\x00keylogger\x00"))
	if err := os.WriteFile(target, data, 0600); err != nil {
		t.Fatal(err)
	}
	extractor := NewExtractor()
	before := extractor.scanHeuristics(target, int64(len(data)))
	if len(before) != 3 {
		t.Fatalf("unrecognized/unscanned references were hidden: %+v", before)
	}
	extractor.analyzeNativeSo(target)
	after := extractor.scanHeuristics(target, int64(len(data)))
	if len(after) != 1 || !strings.Contains(after[0], "keylogger") {
		t.Fatalf("native-reference duplicates or unrelated suppression: %+v", after)
	}
	for _, rule := range []string{"native-id: str-pm install", "native-id: str-/system/bin/sh"} {
		count := 0
		for _, finding := range extractor.Findings {
			for _, stage := range finding.Stages {
				if stage == rule {
					count++
				}
			}
		}
		if count != 1 {
			t.Errorf("native reference %s count %d, want one", rule, count)
		}
	}
	otherTarget := filepath.Join(filepath.Dir(target), "unscanned.so")
	if err := os.WriteFile(otherTarget, data, 0600); err != nil {
		t.Fatal(err)
	}
	if hits := extractor.scanHeuristics(otherTarget, int64(len(data))); len(hits) != 3 {
		t.Fatalf("another path's native references suppressed this file: %+v", hits)
	}
	extractor.resetState()
	if hits := extractor.scanHeuristics(target, int64(len(data))); len(hits) != 3 {
		t.Fatalf("native-reference index leaked across analysis runs: %+v", hits)
	}
}

func TestNativePrecisionRound3LocalAPK(t *testing.T) {
	archive, err := zip.OpenReader(filepath.Join("..", "..", "..", "viruses", "ecdd92123fbe0f566c88b94965e26203c9fd99ef62c9316beede94f212cd0c25.apk"))
	if err != nil {
		t.Skip("local APK fixture unavailable")
	}
	defer archive.Close()
	checked := 0
	for _, entry := range archive.File {
		if !strings.HasSuffix(entry.Name, "libshadowhook.so") && !strings.HasSuffix(entry.Name, "libc++_shared.so") && !strings.HasSuffix(entry.Name, "libconscrypt_jni.so") {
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
		report, _ := AnalyzeNativeGo(data)
		for _, finding := range report.Findings {
			if finding.ID == "entropy-elevated" || strings.HasSuffix(entry.Name, "libshadowhook.so") && (finding.ID == "import-prctl" || finding.ID == "import-mprotect") {
				if finding.Severity != "info" || finding.Assessment != "inventory" {
					t.Errorf("%s routine property became capability: %+v", entry.Name, finding)
				}
			}
		}
		checked++
	}
	if checked != 6 {
		t.Fatalf("checked %d libraries, want six ABI copies", checked)
	}
}
