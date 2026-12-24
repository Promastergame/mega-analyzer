package main

// Wiring tests: applyNativeScan must carry the structured PE/CLI sections
// into the machine-code report, and the standalone Markdown must project
// them — the same data machine_code.json carries untouched.

import (
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/peinspect"
	"mega-analyzer/pkg/internal/testutil"
	"mega-analyzer/pkg/internal/types"
)

func machineCodePETestScan() *apkloader.NativeScanReport {
	return &apkloader.NativeScanReport{
		TargetFormat: "pe",
		TargetArch:   "x86",
		Score:        5,
		Verdict:      "low-risk",
		Findings: []apkloader.NativeFinding{
			{ID: "no-aslr", Category: "hardening", Severity: "medium", Confidence: "high", Title: "ASLR off"},
		},
		PE: &peinspect.Metadata{
			Architecture:      "x86",
			EntryPointRVA:     0x1000,
			EntryPointSection: ".text",
			TLSCallbacks:      1,
			TLSStatus:         "callbacks outside image",
			OverlaySize:       8,
			AnalysisStatus:    "ok",
			Sections:          []peinspect.SectionView{{Name: ".text", Permissions: "r-x", VirtualSize: 0x100, RawSize: 0x200}},
			Signature:         peinspect.Signature{Status: "present", Kind: "embedded", Integrity: "unverifiable", Trust: "unknown"},
			Diagnostics:       []string{"suspicious section name"},
		},
		DotNet: &peinspect.DotNetInfo{
			IsDotNet:         true,
			AssemblyName:     "Evil",
			AssemblyVersion:  "1.0.0.0",
			Culture:          "neutral",
			EntryPoint:       "NS.Program.Main",
			TargetFramework:  ".NETFramework,Version=v4.0",
			PInvokes:         []string{"kernel32!VirtualAlloc"},
			DynamicLoadHints: []string{"Assembly::Load"},
			ILMethodsWalked:  2,
			ILCallSites: []peinspect.ILCallSite{
				{Caller: "NS.Program.Main", ILOffset: 0, Op: "call", Target: "Assembly::Load", Token: 0x0A000001},
			},
		},
	}
}

func TestApplyNativeScanCopiesPEStructure(t *testing.T) {
	scan := machineCodePETestScan()
	report := &types.MachineCodeReport{}
	applyNativeScan(report, scan)
	if report.Format != "pe" || report.Arch != "x86" || report.Score != 5 || report.Verdict != "low-risk" {
		t.Errorf("base fields not copied: %+v", report)
	}
	if len(report.Findings) != 1 || report.Findings[0].Title != "ASLR off" {
		t.Errorf("findings not copied: %+v", report.Findings)
	}
	if report.PE == nil || len(report.PE.Sections) != 1 || report.PE.EntryPointRVA != 0x1000 {
		t.Errorf("PE structure not copied: %+v", report.PE)
	}
	if report.DotNet == nil || len(report.DotNet.ILCallSites) != 1 || report.DotNet.AssemblyName != "Evil" {
		t.Errorf("DotNet summary not copied: %+v", report.DotNet)
	}
	applyNativeScan(report, nil) // must keep the report intact
	if report.PE == nil || report.DotNet == nil {
		t.Error("nil scan cleared the report")
	}
}

func TestRenderMachineCodeMarkdownPESections(t *testing.T) {
	report := &types.MachineCodeReport{Target: "a.exe"}
	applyNativeScan(report, machineCodePETestScan())
	md := renderMachineCodeMarkdown(report)
	for _, want := range []string{
		"## PE structure",
		".text",
		"RVA 0x1000",
		"present / integrity unverifiable",
		"suspicious section name",
		"## .NET assembly",
		"Evil, Version=1.0.0.0",
		"NS.Program.Main",
		"kernel32!VirtualAlloc",
		"Assembly::Load",
		"2 methods walked, 1 callsites",
		"| NS.Program.Main | call | Assembly::Load |",
		"## Findings",
		"ASLR off",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
}

// A standalone PE run must also produce the main HTML/Markdown report
// (with the finding inside), not only machine_code/ sidecar files.
func TestStandaloneMachineCodeGeneratesMainReport(t *testing.T) {
	dir := testutil.TempDir(t)
	outDir := filepath.Join(dir, "out")
	exePath := filepath.Join(dir, "sample.exe")
	if err := os.WriteFile(exePath, []byte("MZ\x90\x00fake-pe"), 0600); err != nil {
		t.Fatal(err)
	}
	app := NewApp()
	app.opts = &CLIOptions{Target: exePath, Output: outDir}
	t.Cleanup(app.closeRunLogger)
	if err := app.initialize(); err != nil {
		t.Fatal(err)
	}
	report := &types.MachineCodeReport{Target: exePath, Format: "pe", Arch: "x86", Score: 5, Verdict: "low-risk"}
	applyNativeScan(report, machineCodePETestScan())
	if err := app.generateStandaloneMachineCodeReport(exePath, report, outDir, time.Second); err != nil {
		t.Fatalf("standalone main report: %v", err)
	}
	for _, name := range []string{"REPORT.html", "REPORT.md"} {
		data, err := os.ReadFile(filepath.Join(outDir, name))
		if err != nil {
			t.Fatalf("missing main report %s: %v", name, err)
		}
		if !strings.Contains(string(data), "ASLR off") {
			t.Errorf("main report %s missing the machine-code finding", name)
		}
	}
}

func machineCodePEFixture() []byte {
	data := make([]byte, 0x400)
	copy(data, "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:], 0x40)
	copy(data[0x40:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(data[0x44:], 0x14c)
	binary.LittleEndian.PutUint16(data[0x46:], 1)
	binary.LittleEndian.PutUint16(data[0x54:], 224)
	opt := data[0x58:]
	binary.LittleEndian.PutUint16(opt, 0x10b)
	binary.LittleEndian.PutUint32(opt[60:], 0x200)
	binary.LittleEndian.PutUint32(opt[92:], 16)
	sec := opt[224:]
	copy(sec, ".text")
	binary.LittleEndian.PutUint32(sec[8:], 0x200)
	binary.LittleEndian.PutUint32(sec[12:], 0x1000)
	binary.LittleEndian.PutUint32(sec[16:], 0x200)
	binary.LittleEndian.PutUint32(sec[20:], 0x200)
	binary.LittleEndian.PutUint32(sec[36:], 0x60000020)
	return data
}

func rar5HeaderFixture(body []byte) []byte {
	data := []byte("Rar!\x1a\x07\x01\x00\x00\x00\x00\x00")
	data = append(data, byte(len(body)))
	data = append(data, body...)
	binary.LittleEndian.PutUint32(data[8:], crc32.ChecksumIEEE(data[12:]))
	return data
}

func TestAugmentMachineCodeOverlayAndExtensionMismatch(t *testing.T) {
	archive := rar5HeaderFixture([]byte{1, 0, 0})
	// Type 4, common flags 0, version 0, encryption flags 0, KDF count and salt.
	crypt := rar5HeaderFixture(append([]byte{4, 0, 0, 0, 15}, make([]byte, 16)...))
	crypt = append(crypt, make([]byte, 32)...)
	badCRC := append([]byte(nil), archive...)
	badCRC[8] ^= 1
	for _, tt := range []struct {
		name        string
		overlay     []byte
		rule, title string
	}{
		{"none", nil, "", ""},
		{"small opaque", make([]byte, 4096), "", ""},
		{"large opaque", make([]byte, 2<<20), "native.pe-large-overlay", "Large PE trailing overlay"},
		{"magic only", archive[:8], "", ""},
		{"bad CRC", badCRC, "", ""},
		{"truncated header", archive[:len(archive)-1], "", ""},
		{"truncated encrypted data", crypt[:len(crypt)-1], "", ""},
		{"wrong common flag", rar5HeaderFixture([]byte{4, 4, 0}), "", ""},
		{"plain RAR5", archive, "native.pe-rar5-overlay", "RAR5 header in PE overlay"},
		{"encrypted RAR5", crypt, "native.pe-rar5-overlay", "RAR5 archive-header encryption in PE overlay"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := append(machineCodePEFixture(), tt.overlay...)
			meta, err := peinspect.Inspect(data)
			if err != nil {
				t.Fatal(err)
			}
			report := &types.MachineCodeReport{PE: meta}
			augmentMachineCodeFindings(report, data, "sample.bin")
			if len(report.Findings) == 0 || report.Findings[0].RuleID != "native.extension-mismatch" || report.Findings[0].Assessment != "inventory" {
				t.Fatalf("missing contextual extension finding: %+v", report.Findings)
			}
			if tt.rule == "" {
				if len(report.Findings) != 1 {
					t.Fatalf("unexpected overlay finding: %+v", report.Findings)
				}
				return
			}
			if len(report.Findings) != 2 {
				t.Fatalf("missing overlay finding: %+v", report.Findings)
			}
			f := report.Findings[1]
			if f.RuleID != tt.rule || f.Title != tt.title || f.Assessment != "inventory" || f.FileOffset == nil || *f.FileOffset != 0x400 {
				t.Fatalf("incorrect overlay classification: %+v", f)
			}
		})
	}
}

func TestRenderMachineCodeMarkdownPEManagedMitigationStates(t *testing.T) {
	for _, tc := range []struct {
		meta           *peinspect.Metadata
		cfg, signature string
	}{
		{nil, "unknown", "unknown"},
		{&peinspect.Metadata{}, "missing", "unknown"},
		{&peinspect.Metadata{Signature: peinspect.Signature{Status: "absent"}}, "missing", "unsigned"},
		{&peinspect.Metadata{CFValid: true, DllCharacteristics: 0x4000, Signature: peinspect.Signature{Status: "invalid"}}, "enabled", "invalid"},
	} {
		md := renderMachineCodeMarkdown(&types.MachineCodeReport{Format: "pe-dotnet", PE: tc.meta})
		if !strings.Contains(md, "| CFG (Guard CF) | "+tc.cfg+" |") || !strings.Contains(md, "| Authenticode | "+tc.signature+" |") {
			t.Fatalf("expected CFG=%s and Authenticode=%s:\n%s", tc.cfg, tc.signature, md)
		}
	}
}

func TestRenderMachineCodeMarkdownNoPENoSections(t *testing.T) {
	report := &types.MachineCodeReport{Target: "lib.so", Format: "elf"}
	md := renderMachineCodeMarkdown(report)
	if strings.Contains(md, "## PE structure") || strings.Contains(md, "## .NET assembly") {
		t.Errorf("non-PE report must not render PE/.NET sections:\n%s", md)
	}
}
