package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/types"
)

// A valid, empty shared ELF image with no scored indicators. Its absence of
// findings says nothing about whether an arbitrary native program is safe.
func nativeCoverageELF() []byte {
	data := make([]byte, 64)
	copy(data, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(data[16:], 3)   // ET_DYN
	binary.LittleEndian.PutUint16(data[18:], 183) // EM_AARCH64
	binary.LittleEndian.PutUint32(data[20:], 1)
	binary.LittleEndian.PutUint16(data[52:], 64)
	return data
}

func TestNativeFallbackReportsLimitedScopeWithoutSafetyVerdict(t *testing.T) {
	scan, rustRan, notes := resolveNativeScan(nativeCoverageELF(), nil, errors.New("not linked in fixture"))
	if scan == nil || rustRan || scan.Score != 0 || scan.Verdict != "no-risk-indicators" {
		t.Fatalf("fallback implied safety or failed: %+v, rust=%t", scan, rustRan)
	}
	if !strings.Contains(strings.Join(notes, "\n"), nativeStaticAnalysisNote) {
		t.Fatalf("missing analysis limitations: %v", notes)
	}
	scan.Findings = append(scan.Findings, apkloader.NativeFinding{Category: "inventory", Assessment: "inventory", Severity: "info", Title: "Network import"})
	number := uint64(279)
	scan.CodeAnalysis = &types.NativeCodeAnalysis{Status: "partial", Functions: 1, DecodedInstructions: 3, UnknownInstructions: 1,
		CallSites: []types.NativeCallSite{{Address: 0x401108, FileOffset: 0x108, Name: "memfd_create", ABI: "aarch64-linux", Number: &number,
			Arguments: []types.NativeArgument{{Known: true, Value: 0}, {Known: false}}}},
		Limitations: []string{"Local constants only."}}
	report := &types.MachineCodeReport{Target: "renamed-library.so", Notes: notes}
	applyNativeScan(report, scan)
	dir := testutil.TempDir(t)
	if err := writeMachineCodeReports(report, dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "machine_code.json"))
	if err != nil {
		t.Fatal(err)
	}
	var exported types.MachineCodeReport
	if err := json.Unmarshal(data, &exported); err != nil {
		t.Fatal(err)
	}
	if exported.ScannerVersion != "go-native/1.1" || exported.AnalysisScope != "static-heuristics" || exported.Verdict != "no-risk-indicators" || exported.Findings[0].Assessment != "inventory" {
		t.Fatalf("JSON lost scanner, scope, verdict or assessment: %+v", exported)
	}
	if exported.CodeAnalysis == nil || exported.CodeAnalysis.UnknownInstructions != 1 || len(exported.CodeAnalysis.CallSites) != 1 ||
		!exported.CodeAnalysis.CallSites[0].Arguments[0].Known || exported.CodeAnalysis.CallSites[0].Arguments[0].Value != 0 || exported.CodeAnalysis.CallSites[0].Arguments[1].Known {
		t.Fatalf("JSON lost code coverage or known-zero/unknown distinction: %+v", exported.CodeAnalysis)
	}
	md, err := os.ReadFile(filepath.Join(dir, "MACHINE_CODE.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"**Scanner**: go-native/1.1", "**Analysis scope**: static-heuristics", "**Assessment**: inventory", "does not establish safety", "no-risk-indicators", "ARM instruction analysis (Go)", "0x401108 | 0x108 | memfd_create", "aarch64-linux / 279", "0x0, ?", "Local constants only."} {
		if !strings.Contains(string(md), want) {
			t.Errorf("Markdown omitted %q", want)
		}
	}
}

func TestNativeARMUsesGoEvenWithSuccessfulRustResult(t *testing.T) {
	primary := &apkloader.NativeScanReport{ScannerVersion: "rust-fixture", Score: 99, Verdict: "fixture"}
	scan, rustRan, notes := resolveNativeScan(nativeCoverageELF(), primary, nil)
	if scan == nil || scan == primary || rustRan || scan.ScannerVersion != "go-native/1.1" || scan.Score != 0 || scan.CodeAnalysis == nil || scan.CodeAnalysis.Status != "unavailable" {
		t.Fatalf("ARM did not select Go or hid missing instruction metadata: %+v, rust=%t", scan, rustRan)
	}
	if len(notes) != 2 || !strings.Contains(notes[0], "Go ARM engine") || strings.Contains(strings.Join(notes, "\n"), "Rust native scanner unavailable") {
		t.Fatalf("intentional engine selection reported as failure: %v", notes)
	}
}

func TestNativePrimaryRetainsScoreAndDisclosesStaticScope(t *testing.T) {
	primary := &apkloader.NativeScanReport{ScannerVersion: "rust-fixture", Score: 42, Verdict: "medium"}
	scan, rustRan, notes := resolveNativeScan(nil, primary, nil)
	if scan != primary || !rustRan || scan.Score != 42 || scan.Verdict != "medium" || len(notes) != 1 || notes[0] != nativeStaticAnalysisNote {
		t.Fatalf("primary scoring or coverage disclosure lost: %+v, %t, %v", scan, rustRan, notes)
	}
}
