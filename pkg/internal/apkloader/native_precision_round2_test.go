package apkloader

import (
	"archive/zip"
	"debug/elf"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestELFRelroRequiresDynamicLoader(t *testing.T) {
	static := nativeELFFixture(nil, []byte("Go build ID: fixture\x00runtime.main\x00"))
	report, _ := AnalyzeNativeGo(static)
	if report.Hardening.Relro != "not-applicable" || report.Hardening.BindNow != nil || nativeReportHasID(report, "no-relro") {
		t.Fatalf("static image assigned dynamic GOT weakness: %+v", report)
	}
	if report.Hardening.PIE == nil || *report.Hardening.PIE || !nativeReportHasID(report, "no-pie") {
		t.Fatal("ET_EXEC non-PIE posture was lost")
	}
	if report.Hardening.StackCanary != nil || nativeReportHasID(report, "no-canary") {
		t.Fatal("Go image required the C stack-canary ABI")
	}

	dynamic := nativeELFFixture(nil, nil)
	binary.LittleEndian.PutUint16(dynamic[16:], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(dynamic[56:], 2)
	binary.LittleEndian.PutUint32(dynamic[120:], uint32(elf.PT_DYNAMIC))
	report, _ = AnalyzeNativeGo(dynamic)
	if report.Hardening.Relro != "none" || !nativeReportHasID(report, "no-relro") {
		t.Fatal("dynamic ELF without RELRO segment was no longer assessed")
	}
	if report.Hardening.PIE != nil || nativeReportHasID(report, "no-pie") {
		t.Fatal("shared-object role was incorrectly assessed as a PIE executable")
	}
}

func TestNativeJoinedStringEvidenceIsTheActualMatch(t *testing.T) {
	joined := "settings put secure enabled_accessibility_services" + strings.Repeat("unrelated", 50) + "pm install /data/local/tmp/agent.apk"
	report := &NativeScanReport{}
	scanNativeStrings(report, []string{joined})
	for _, id := range []string{"str-pm install", "str-/data/local/tmp"} {
		found := false
		for _, finding := range report.Findings {
			if finding.ID != id {
				continue
			}
			found = true
			if !strings.Contains(finding.Evidence, strings.TrimPrefix(id, "str-")) || strings.Contains(finding.Evidence, "settings put") || strings.Contains(finding.Evidence, "unrelated") {
				t.Errorf("joined run supplied unrelated context: %+v", finding)
			}
			if !strings.Contains(finding.Evidence, "boundaries are unresolved") {
				t.Error("joined literal boundary uncertainty was hidden")
			}
		}
		if !found {
			t.Errorf("actual matched reference %q lost", id)
		}
	}
}

func TestNativeUbiquitousImportsRemainNeutralInventory(t *testing.T) {
	report := &NativeScanReport{}
	scanNativeImports(report, []string{"dlopen", "dlsym", "socket", "mmap", "execve"})
	scanNativeStrings(report, []string{"/data/local/tmp"})
	for _, finding := range report.Findings {
		if finding.ID == "import-execve" {
			if finding.Severity != "high" || finding.Assessment != "capability" {
				t.Errorf("process execution capability unexpectedly suppressed: %+v", finding)
			}
			continue
		}
		if finding.Assessment != "inventory" || finding.Severity != "info" {
			t.Errorf("routine import/path contributes risk: %+v", finding)
		}
	}
}

func TestNativeExtractorDoesNotDuplicateHardening(t *testing.T) {
	target := filepath.Join(t.TempDir(), "libmedia_codec.so")
	data := nativeELFFixture(nil, nil)
	if err := os.WriteFile(target, data, 0600); err != nil {
		t.Fatal(err)
	}
	extractor := NewExtractor()
	extractor.analyzeNativeSo(target)
	var pieCount int
	for _, finding := range extractor.Findings {
		if strings.Contains(finding.Reason, "PIE disabled") || strings.Contains(finding.Reason, "Position Independent Executable) is disabled") {
			pieCount++
		}
		if strings.Contains(finding.Reason, "ELF hardening") && strings.Contains(finding.Reason, "not assessed for a library") {
			t.Error("executable role was inferred from .so suffix")
		}
		if strings.Contains(finding.Reason, "Stack canary is missing") || strings.Contains(finding.Reason, "RELRO is disabled") {
			t.Errorf("summary bool generated an unassessed duplicate: %+v", finding)
		}
	}
	if pieCount != 1 {
		t.Fatalf("PIE finding emitted %d times, want once", pieCount)
	}
}

// Optional static regression against the user's local sample; no native code
// is loaded or executed. The fixture is not a required repository asset.
func TestNativePrecisionRound2LocalAPK(t *testing.T) {
	file := filepath.Join("..", "..", "..", "viruses", "ecdd92123fbe0f566c88b94965e26203c9fd99ef62c9316beede94f212cd0c25.apk")
	archive, err := zip.OpenReader(file)
	if err != nil {
		t.Skip("local APK fixture unavailable")
	}
	defer archive.Close()
	for _, entry := range archive.File {
		if !strings.HasSuffix(entry.Name, ".so") {
			continue
		}
		reader, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(reader, 32<<20))
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		report, recognized := AnalyzeNativeGo(data)
		if !recognized || report.Verdict == "parse-error" {
			t.Fatalf("native fixture %s not analyzed", entry.Name)
		}
		if strings.HasSuffix(entry.Name, "libmedia_codec.so") {
			if report.Hardening.Relro != "not-applicable" || nativeReportHasID(report, "no-relro") || !nativeReportHasID(report, "go-frpc") {
				t.Fatalf("static frpc applicability/identity regression: %+v", report)
			}
		}
		if strings.HasSuffix(entry.Name, "libkeepalive_engine.so") && !nativeReportHasID(report, "guardian-shadowhook-link") {
			t.Error("guardian's ShadowHook import linkage missing")
		}
		for _, finding := range report.Findings {
			if finding.ID == "no-canary" && finding.Severity != "info" {
				t.Errorf("canary symbol inventory contributes risk in %s", entry.Name)
			}
		}
		t.Logf("%s: findings=%d score=%d RELRO=%s guardian-shadowhook=%t", entry.Name, len(report.Findings), report.Score, report.Hardening.Relro, nativeReportHasID(report, "guardian-shadowhook-link"))
	}
}
