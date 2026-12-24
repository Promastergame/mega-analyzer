package apkloader

import (
	"bytes"
	"fmt"
	"strings"

	"mega-analyzer/pkg/internal/peinspect"
)

// RefineNativePE reconciles PE hardening and static packer observations with
// the same parsed metadata on both native scanner paths. It does not rescore
// findings from the Rust engine using the Go scoring policy.
func RefineNativePE(report *NativeScanReport, data []byte) {
	if report == nil || !bytes.HasPrefix(data, []byte("MZ")) {
		return
	}
	meta := report.PE
	if meta == nil {
		var err error
		meta, err = peinspect.Inspect(data)
		if err != nil {
			return
		}
		report.PE = meta
	}
	if report.DotNet == nil {
		if dn, err := peinspect.ParseDotNet(data); err == nil && dn != nil {
			report.DotNet = dn
			report.TargetFormat = "pe-dotnet"
			report.Findings = append(report.Findings, dotnetFindings(dn)...)
		}
	}
	filtered := report.Findings[:0]
	var debuggerQueryPresent bool
	for _, f := range report.Findings {
		debuggerQueryPresent = debuggerQueryPresent || f.ID == "import-IsDebuggerPresent"
		switch f.ID {
		case "no-cfg", "no-cfg-pe", "pe-unsigned", "pe-invalid-certificate", "pe-invalid-signature", "pe-signature-unverified",
			"packer-enigma", "packer-enigma-protector", "packer-pe-corroborated":
			// Rebuilt below from validated PE structure.
			continue
		}
		if strings.HasPrefix(f.ID, "packer-") || f.ID == "pe-section-entropy" || f.ID == "section-entropy-window" || f.ID == "high-entropy-blob" {
			f.Assessment, f.Severity = "inventory", "info"
		}
		filtered = append(filtered, f)
	}
	report.Findings = filtered
	if !debuggerQueryPresent && !strings.HasPrefix(report.ScannerVersion, "go-native/") {
		var local, remote bool
		for _, imp := range inspectPEImports(data).Names {
			switch nativeImportName(imp) {
			case "IsDebuggerPresent":
				local = true
			case "CheckRemoteDebuggerPresent":
				remote = true
			}
		}
		if local {
			report.Findings = append(report.Findings, peDebuggerQueryFinding(remote))
		}
	}
	if !meta.CFGEnabled() {
		title, why := "Control Flow Guard (CFG) disabled", "IMAGE_DLLCHARACTERISTICS_GUARD_CF is unset."
		if meta.DllCharacteristics&0x4000 != 0 {
			title = "Control Flow Guard (CFG) not armed"
			why = fmt.Sprintf("GUARD_CF is set, but load-config CFG instrumentation did not validate (status: %s).", meta.CFGStatus)
		}
		f := mkFinding("no-cfg-pe", "hardening", "medium", title, why)
		f.Confidence = "high"
		report.Findings = append(report.Findings, f)
	}
	sig := meta.Signature
	switch {
	case sig.Status == "absent":
		f := mkFinding("pe-unsigned", "integrity", "low", "No embedded Authenticode signature", "No embedded Authenticode certificate was found. Catalog signatures and publisher trust were not checked.")
		if sig.Note != "" {
			f.Evidence = sig.Note
		}
		report.Findings = append(report.Findings, f)
	case sig.Status == "invalid":
		report.Findings = append(report.Findings, mkFinding("pe-invalid-certificate", "integrity", "medium", "Invalid embedded Authenticode certificate table", "The file contains a certificate directory, but its embedded certificate data is structurally invalid."))
	case sig.Status == "present" && sig.Integrity == "invalid":
		f := mkFinding("pe-invalid-signature", "integrity", "medium", "Embedded Authenticode integrity check failed", "Offline verification found that the embedded signature or image digest did not validate. Publisher trust was not checked.")
		if sig.Verification != "" {
			f.Evidence = sig.Verification
		}
		report.Findings = append(report.Findings, f)
	case sig.Status == "present" && sig.Integrity != "valid":
		report.Findings = append(report.Findings, mkFinding("pe-signature-unverified", "inventory", "info", "Embedded Authenticode integrity could not be verified", "The embedded certificate table parsed, but the offline check did not establish integrity; publisher trust was not checked."))
	}
	const enigma = "enigmaprotector.com/taggant"
	if off := bytes.Index(data, []byte(enigma)); off >= 0 {
		f := mkFinding("packer-enigma-protector", "packing", "info", "Enigma Protector taggant reference", "A commercial protector taggant string is present. It is not a command-and-control indicator and does not alone establish what code was protected or whether it is malicious.")
		v := uint64(off)
		f.Assessment, f.Confidence = "inventory", "high"
		f.FileOffset, f.Evidence = &v, fmt.Sprintf("%s at file offset %#x", enigma, off)
		report.Findings = append(report.Findings, f)
	}
	addCorroboratedPEPacking(report, meta)
}

func peDebuggerQueryFinding(remote bool) NativeFinding {
	if remote {
		return mkFinding("import-IsDebuggerPresent", "import", "medium", "Debugger-query imports", "IsDebuggerPresent and CheckRemoteDebuggerPresent are both imported. Call sites and branch behavior were not verified.")
	}
	return mkFinding("import-IsDebuggerPresent", "inventory", "info", "Debugger check import (routine runtime import)", "The MSVC CRT routinely imports IsDebuggerPresent for crash handling. This import does not establish an anti-debug gate.")
}

func addCorroboratedPEPacking(report *NativeScanReport, meta *peinspect.Metadata) {
	// A protector name, high entropy or W+X alone is contextual. Require
	// a raw-backed entry point in a high-entropy W+X section plus a separate
	// executable, virtual-only region before scoring the packing hypothesis.
	const execute, write = 0x20000000, 0x80000000
	if meta.EntryPointRVA == 0 {
		return
	}
	var entry, destination *peinspect.SectionView
	for i := range meta.Sections {
		s := &meta.Sections[i]
		if s.Characteristics&execute == 0 {
			continue
		}
		if meta.EntryPointRVA >= s.VA && meta.EntryPointRVA-s.VA < max(s.VirtualSize, s.RawSize) {
			if entry != nil || s.Entropy < 7.2 || s.Characteristics&write == 0 || s.RawSize < 1024 || meta.EntryPointRVA-s.VA >= s.RawSize {
				return // Do not infer a stub from an unavailable or ambiguous entry point.
			}
			entry = s
		} else if s.RawSize == 0 && s.VirtualSize > 0x2000 {
			destination = s
		}
	}
	if entry == nil || destination == nil ||
		entry.VA < destination.VA+destination.VirtualSize && destination.VA < entry.VA+max(entry.VirtualSize, entry.RawSize) {
		return
	}
	f := mkFinding("packer-pe-corroborated", "packing", "medium", "Corroborated PE packing indicators",
		"The entry point lies inside a high-entropy, writable and executable section, and a separate executable section has no backing bytes on disk. The combination is consistent with a runtime-unpacking layout; no unpacking, evasion intent or payload execution was observed.")
	f.Assessment = "evasion"
	f.Evidence = fmt.Sprintf("entry=%#x section=%s entropy=%.2f W+X; virtual-only section=%s rva=%#x size=%#x", meta.EntryPointRVA, entry.Name, entry.Entropy, destination.Name, destination.VA, destination.VirtualSize)
	off := entry.Raw + meta.EntryPointRVA - entry.VA
	f.FileOffset = &off
	report.Findings = append(report.Findings, f)
}
