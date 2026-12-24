package apkloader

import (
	"encoding/binary"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/peinspect"
)

func TestNativePEMitigationAndSignatureStates(t *testing.T) {
	for _, tc := range []struct {
		name, cfgTitle, signatureID string
		flag                        uint16
		valid                       bool
		signature                   peinspect.Signature
	}{
		{"unset", "disabled", "pe-unsigned", 0, true, peinspect.Signature{Status: "absent"}},
		{"flag only", "not armed", "pe-invalid-certificate", 0x4000, false, peinspect.Signature{Status: "invalid"}},
		{"armed", "", "pe-invalid-signature", 0x4000, true, peinspect.Signature{Status: "present", Integrity: "invalid"}},
		{"unverified", "", "pe-signature-unverified", 0x4000, true, peinspect.Signature{Status: "present", Integrity: "unverifiable"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &NativeScanReport{Score: 7, Verdict: "fixture", PE: &peinspect.Metadata{DllCharacteristics: tc.flag, CFValid: tc.valid, Signature: tc.signature}, Findings: []NativeFinding{{ID: "no-cfg"}, {ID: "no-cfg-pe"}}}
			for range 2 {
				RefineNativePE(r, []byte("MZ"))
			}
			var cfg, signature int
			for _, f := range r.Findings {
				switch f.ID {
				case "no-cfg":
					t.Fatal("obsolete CFG ID")
				case "no-cfg-pe":
					cfg++
					if !strings.HasSuffix(f.Title, tc.cfgTitle) || f.Assessment != "hardening" {
						t.Fatalf("wrong CFG finding: %+v", f)
					}
				case tc.signatureID:
					signature++
				default:
					t.Fatalf("unexpected finding %+v", f)
				}
			}
			if signature != 1 || cfg > 1 || (cfg == 1) != (tc.cfgTitle != "") || r.Score != 7 || r.Verdict != "fixture" {
				t.Fatalf("PE assessment does not agree with metadata or changed primary score: %+v", r)
			}
		})
	}
}

func TestNativePEPackerEvidenceRequiresCorroboration(t *testing.T) {
	for _, hasVirtualDestination := range []bool{false, true} {
		sections := []peinspect.SectionView{{Name: ".text", VA: 0x1000, Raw: 0x200, RawSize: 0x400, Characteristics: 0xe0000020, Entropy: 7.9}}
		if hasVirtualDestination {
			sections = append(sections, peinspect.SectionView{Name: ".other", VA: 0x2000, VirtualSize: 0x3000, Characteristics: 0x60000020})
		}
		r := &NativeScanReport{PE: &peinspect.Metadata{EntryPointRVA: 0x1040, Sections: sections}, Findings: []NativeFinding{{ID: "packer-rwx-section", Severity: "high"}}}
		RefineNativePE(r, []byte("MZ\x00enigmaprotector.com/taggant"))
		var contextual, corroboration int
		for _, f := range r.Findings {
			switch f.ID {
			case "packer-enigma-protector", "packer-rwx-section":
				contextual++
				if f.Assessment != "inventory" || f.Severity != "info" {
					t.Fatalf("single packer observation escalated: %+v", f)
				}
			case "packer-pe-corroborated":
				corroboration++
				if f.Assessment != "evasion" || f.FileOffset == nil || *f.FileOffset != 0x240 {
					t.Fatalf("wrong combined observation: %+v", f)
				}
			}
		}
		if contextual != 2 || (corroboration == 1) != hasVirtualDestination {
			t.Fatalf("virtual destination=%t: %+v", hasVirtualDestination, r.Findings)
		}
	}
}

func TestNativePENumericPinSectionEdge(t *testing.T) {
	fixture := peImportTableFixture(0)
	data := append(append([]byte(nil), fixture[:0x400]...), make([]byte, 0x800)...)
	secAt := 0x98 + 240
	binary.LittleEndian.PutUint32(data[secAt+16:], 0x200)
	const start = 0x200
	for i := range 0x200 {
		data[start+i] = byte(i)
	}
	// The first section edge borders zero padding; a local 1 KiB window
	// alone would not see enough high-entropy bytes to reject this candidate.
	copy(data[start:], "\x00password:\x001234\x00")
	copy(data[0xa00:], "\x00password:\x004875\x00")
	noise := nativePENumericNoiseRanges(data)
	if len(noise) != 1 || noise[0].start != start {
		t.Fatalf("high-entropy section not measured: %+v", noise)
	}
	pins := numericPinFindings(data, "fixture.exe", map[string]bool{}, true)
	seenCalm := false
	for _, item := range pins {
		if item.PayloadFull == "1234" {
			t.Fatalf("high-entropy edge produced a PIN candidate: %+v", item)
		}
		seenCalm = seenCalm || item.PayloadFull == "4875"
	}
	if !seenCalm {
		t.Fatalf("calm contextual PIN candidate lost: %+v", pins)
	}
}

func TestNativePECRTDebuggerImportIsContextOnly(t *testing.T) {
	r := &NativeScanReport{}
	scanNativeImports(r, []string{"IsDebuggerPresent:KERNEL32.dll", "OutputDebugStringW:KERNEL32.dll", "NtQueryInformationProcess:NTDLL.dll"})
	for _, f := range r.Findings {
		if f.ID == "import-IsDebuggerPresent" {
			if f.Assessment != "inventory" || f.Severity != "info" {
				t.Fatalf("ordinary CRT imports corroborated anti-debug: %+v", f)
			}
			return
		}
	}
	t.Fatal("missing debugger-query inventory")
}
