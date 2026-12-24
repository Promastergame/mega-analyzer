package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/boundedfile"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/peinspect"
	"mega-analyzer/pkg/internal/types"
)

// ═══════════════════════════════════════════════════════════════════════════════
// MACHINE CODE ANALYSIS — direct PE / ELF / .so binary forensics
//
// Routes raw native binaries to the Go ARM engine or optional Rust scanner
// for other architectures. Produces a stand-alone Markdown + JSON
// report under <output>/machine_code/. Intended for users analysing libraries
// extracted manually, malware blobs, or non-Android executables.
// ═══════════════════════════════════════════════════════════════════════════════

// IsLikelyMachineCodeTarget is a filename hint, not proof of native code.
// Automatic routing and sidecar discovery must also verify the file magic.
// A generic .bin suffix can describe compiled Android XML or arbitrary assets.
func IsLikelyMachineCodeTarget(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".so", ".dll", ".exe", ".elf", ".dylib", ".o", ".a", ".sys":
		return true
	}
	return false
}

// nativeMagicPrefixes lists the leading bytes that identify a raw
// machine-code binary regardless of file extension. Native *executables*
// (unlike .so/.dll libraries) are routinely shipped with no extension at
// all on Linux/Android — relying on filepath.Ext alone silently drops the
// standalone-machine-code path for them and lets them fall through to the
// APK/DEX pipeline, which then fails with "unrecognized input format".
var nativeMagicPrefixes = [][]byte{
	{0x7F, 'E', 'L', 'F'},    // ELF (Linux / Android native executables & libs)
	{0xCF, 0xFA, 0xED, 0xFE}, // Mach-O 64-bit, little-endian
	{0xCE, 0xFA, 0xED, 0xFE}, // Mach-O 32-bit, little-endian
	{0xFE, 0xED, 0xFA, 0xCF}, // Mach-O 64-bit, big-endian
	{0xFE, 0xED, 0xFA, 0xCE}, // Mach-O 32-bit, big-endian
}

// HasMachineCodeMagic peeks at the first bytes of path and reports whether
// they match a known native-binary signature. Extensions alone are insufficient;
// both automatic routing and APK sidecar discovery require this check. The
// magic bytes for ELF/PE/Mach-O never collide with APK/ZIP ("PK\x03\x04"),
// DEX ("dex\n"), or any other format this analyzer routes on, so it is safe
// to try unconditionally rather than gating on "no extension".
func HasMachineCodeMagic(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	var buf [8]byte
	n, err := io.ReadFull(f, buf[:])
	if err != nil && n < 2 {
		return false
	}
	if buf[0] == 'M' && buf[1] == 'Z' {
		info, err := f.Stat()
		return err == nil && peinspect.HasImageHeader(f, info.Size())
	}
	for _, magic := range nativeMagicPrefixes {
		if n >= len(magic) && bytesHasPrefix(buf[:n], magic) {
			return true
		}
	}
	// Universal Mach-O and JVM class files share CAFEBABE. A fat header
	// stores a small architecture count here; a JVM header stores version
	// words (major >= 45). Requiring a plausible count keeps Kotlin's
	// DebugProbesKt.bin and other class assets out of native inventory.
	if n == len(buf) {
		var count uint32
		switch binary.BigEndian.Uint32(buf[:4]) {
		case 0xCAFEBABE:
			count = binary.BigEndian.Uint32(buf[4:])
		case 0xBEBAFECA:
			count = binary.LittleEndian.Uint32(buf[4:])
		}
		return count > 0 && count <= 16
	}
	return false
}

func bytesHasPrefix(b, prefix []byte) bool {
	if len(b) < len(prefix) {
		return false
	}
	for i, p := range prefix {
		if b[i] != p {
			return false
		}
	}
	return true
}

// nonNativeExtensions are extensions the rest of the pipeline already
// routes explicitly (APK / archive / DEX / patch families). Magic-byte
// sniffing is skipped for these so an SFX-style polyglot (e.g. a .zip with
// a prepended PE/MZ stub) still goes through the format it was named for
// instead of being hijacked into machine-code mode.
var nonNativeExtensions = map[string]bool{
	".apk": true, ".xapk": true, ".apks": true, ".apkm": true, ".aab": true,
	".obb": true, ".ipa": true, ".zip": true,
	".jar": true, ".war": true, ".ear": true, ".aar": true,
	".dex": true, ".vdex": true, ".odex": true, ".art": true, ".oat": true,
	".patch": true, ".diff": true,
}

func isKnownNonNativeExtension(path string) bool {
	return nonNativeExtensions[strings.ToLower(filepath.Ext(path))]
}

// (типы MachineCodeReport / MachineCodeStatistics теперь живут в pkg/internal/types)
// Здесь оставляем только конвертеры и рендереры.

// handleMachineCode runs the machine-code analysis path end-to-end.
// On platforms / builds without the Rust bridge it falls back to a
// pure-Go native analysis.
func (a *App) handleMachineCode(absTarget string) error {
	a.output.Info("══════ Machine-Code Analysis ══════")
	a.output.Info("Target: %s", absTarget)

	info, err := os.Stat(absTarget)
	if err != nil {
		return fmt.Errorf("stat machine-code target: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("machine-code mode expects a file, got directory: %s", absTarget)
	}

	data, err := os.ReadFile(absTarget)
	if err != nil {
		return fmt.Errorf("read machine-code target: %w", err)
	}

	startedAt := time.Now()

	report := &types.MachineCodeReport{
		GeneratedAt:   startedAt,
		EngineVersion: Version,
		Target:        absTarget,
		Size:          info.Size(),
		Statistics: types.MachineCodeStatistics{
			BySeverity: map[string]int{},
			ByCategory: map[string]int{},
		},
	}

	scan, rustRan, notes := nativeScanWithFallback(data)
	if !rustRan && scan != nil && len(notes) > 0 && strings.HasPrefix(notes[0], "Rust native scanner") {
		a.output.Warning("%s; using %s", notes[0], scan.ScannerVersion)
	}
	report.Notes = append(report.Notes, notes...)
	report.Verdict = "unavailable"
	applyNativeScan(report, scan)

	// Crack points + embedded secrets via the pure-Go symbol/string scan. These
	// run regardless of whether the Rust scanner was available. The numeric-PIN
	// heuristic specifically is fallback-only: the Rust scan already covers it
	// (plus linker string-merge recovery Go doesn't attempt), so running both
	// would double-report every short digit run.
	report.CrackPoints = apkloader.DetectNativeCrackPoints(data, absTarget)
	report.Findings = append(report.Findings, nativeSecretsToFindings(apkloader.NativeSecretFindings(data, absTarget, a.opts.MCRevealSecrets, !rustRan))...)
	augmentMachineCodeFindings(report, data, absTarget)

	outDir := a.opts.Output
	if outDir == "" {
		outDir = "analysis_output"
	}
	mcDir := filepath.Join(outDir, "machine_code")
	if err := os.MkdirAll(mcDir, 0o755); err != nil {
		return fmt.Errorf("create machine-code output dir: %w", err)
	}

	if err := writeMachineCodeReports(report, mcDir); err != nil {
		return err
	}

	elapsed := time.Since(startedAt)
	a.output.Success("Machine-code analysis done in %s", elapsed.Round(time.Millisecond))
	a.output.Info("Format: %s  Arch: %s  Verdict: %s  Score: %d/100",
		emptyOrDash(report.Format), emptyOrDash(report.Arch),
		emptyOrDash(report.Verdict), report.Score)
	if scan != nil {
		a.output.Info("Scanner: %s  Scope: %s", emptyOrDash(report.ScannerVersion), report.AnalysisScope)
		a.output.Info("Coverage: limited static checks; general data flow and runtime behavior are not analyzed. Score is not a safety guarantee.")
	}
	if code := report.CodeAnalysis; code != nil {
		a.output.Info("ARM code: %s; %d functions, %d decoded, %d unsupported, %d resolved call sites; limited=%t",
			code.Status, code.Functions, code.DecodedInstructions, code.UnknownInstructions, len(code.CallSites), code.LimitReached)
	}
	a.output.Info("Findings: %d  →  %s", len(report.Findings),
		filepath.Join(mcDir, "MACHINE_CODE.md"))
	if report.PE != nil {
		a.output.Info("PE: %d sections  entry 0x%x (%s)  overlay %d bytes  signature %s/%s",
			len(report.PE.Sections), report.PE.EntryPointRVA,
			emptyOrDash(report.PE.EntryPointSection), report.PE.OverlaySize,
			emptyOrDash(signatureStatusLabel(report.PE.Signature.Status)), emptyOrDash(report.PE.Signature.Integrity))
	}
	if report.DotNet != nil && report.DotNet.IsDotNet {
		trunc := ""
		if report.DotNet.ILTruncated {
			trunc = ", truncated"
		}
		a.output.Info(".NET: %s %s  entry %s  IL: %d methods, %d callsites%s",
			emptyOrDash(report.DotNet.AssemblyName), emptyOrDash(report.DotNet.AssemblyVersion),
			emptyOrDash(report.DotNet.EntryPoint),
			report.DotNet.ILMethodsWalked, len(report.DotNet.ILCallSites), trunc)
	}

	// A standalone machine-code run must produce the same main HTML/Markdown
	// report as an APK run (with the machine-code section inside), not just
	// the sidecar files under machine_code/ - otherwise the run looks like
	// it silently stopped after the console summary.
	if err := a.generateStandaloneMachineCodeReport(absTarget, report, outDir, elapsed); err != nil {
		a.output.Warning("Full report generation failed (standalone machine-code reports were still written): %v", err)
		return nil
	}
	a.output.PrintNextSteps(outDir, !a.opts.NoHTML, nil)

	return nil
}

// generateStandaloneMachineCodeReport folds a standalone machine-code scan
// into a regular AnalysisResult (findings as native artifacts so the typed
// conversion, scoring and evidence graph treat them exactly like APK
// native findings) and renders the main reports through generateReports.
func (a *App) generateStandaloneMachineCodeReport(absTarget string, report *types.MachineCodeReport, outDir string, elapsed time.Duration) error {
	result := types.NewAnalysisResult(absTarget)
	// The target is a file, not a directory: artifact path normalization
	// relativizes against TargetDir, which would collapse the exe name to
	// "." in evidence locations.
	result.TargetDir = filepath.Dir(absTarget)
	result.Duration = types.Duration(elapsed)
	result.Run = &types.RunMetadata{
		Status:   "complete",
		Identity: map[string]string{"target": filepath.Base(absTarget)},
	}
	if sum, ok := fileSHA256(absTarget); ok {
		result.Run.ArtifactSHA256 = sum
	}
	result.MachineCodeReports = []types.MachineCodeReport{*report}
	displayPath := filepath.Base(absTarget)
	for _, f := range report.Findings {
		artifact := types.ArtifactFinding{
			Path:        displayPath,
			Severity:    types.ParseSeverity(f.Severity),
			Title:       f.Title,
			Description: f.Description,
			Line:        1,
		}
		if f.RuleID == "" {
			// Embedded-secret findings from the offline classifier ride the
			// same stages the extractor uses for them in APK scans.
			artifact.Reason = f.Description
			artifact.Payload = f.Evidence
			artifact.Stages = []string{"native", "secret", "llmkeys"}
		} else {
			id := strings.TrimPrefix(f.RuleID, "native.")
			artifact.Reason = fmt.Sprintf("[%s] %s: %s (Evidence: %s)", f.Category, f.Title, f.Description, f.Evidence)
			artifact.Payload = f.Evidence
			artifact.Stages = []string{"native-id: " + id, "native-category: " + f.Category, "native-assessment: " + f.Assessment}
		}
		if f.PayloadFull != nil {
			artifact.PayloadFull = *f.PayloadFull
		}
		result.ArtifactFindings = append(result.ArtifactFindings, artifact)
	}
	if len(report.CrackPoints) > 0 {
		result.CrackPoint = &types.CrackPointResult{Points: append([]types.CrackPoint(nil), report.CrackPoints...)}
		high := 0
		for _, cp := range report.CrackPoints {
			if cp.Confidence >= crackPointHighConfidence {
				high++
			}
			art := apkloader.CrackPointArtifact(cp, "native")
			if art.Path == absTarget {
				art.Path = displayPath
			}
			result.ArtifactFindings = append(result.ArtifactFindings, art)
		}
		result.CrackPoint.TotalHighConf = high
	}
	ctx, stop := a.setupContext()
	defer stop()
	return a.generateReports(ctx, result, outDir)
}

// augmentMachineCodeFindings inventories a PE stored under a data extension
// and trailing bytes outside the mapped image and certificate table.
func augmentMachineCodeFindings(report *types.MachineCodeReport, data []byte, target string) {
	if report == nil || report.PE == nil {
		return
	}
	report.ContextReferences = peNamespaceReferences(data, report.PE)
	ext := strings.ToLower(filepath.Ext(target))
	if ext == ".bin" || ext == ".dat" || ext == ".tmp" {
		report.Findings = append(report.Findings, types.MachineCodeFinding{
			RuleID: "native.extension-mismatch", Category: "format", Assessment: "inventory",
			Severity: "info", Confidence: "high",
			Title:       "PE image under a data extension",
			Description: fmt.Sprintf("File %q parses as a PE image despite its %s extension. The extension does not establish intent.", filepath.Base(target), ext),
			Evidence:    fmt.Sprintf("extension=%s format=pe", ext),
		})
	}
	for _, region := range report.PE.OverlayRanges() {
		if region.Start >= region.End || region.End > uint64(len(data)) {
			continue
		}
		off, size := region.Start, region.End-region.Start
		rule, title, desc := "native.pe-large-overlay", "Large PE trailing overlay",
			fmt.Sprintf("%d bytes sit outside the mapped image and validated certificate table. Overlays can carry installer data, resources or other appended content; size alone does not establish a payload.", size)
		if rar, encrypted := rar5OverlayAt(data[off:region.End]); rar {
			rule, title = "native.pe-rar5-overlay", "RAR5 header in PE overlay"
			desc = "The trailing region begins with a CRC-validated RAR5 archive header. This is consistent with a self-extracting archive; archive contents, completeness and execution were not verified."
			if encrypted {
				title = "RAR5 archive-header encryption in PE overlay"
				desc = "The trailing region begins with a CRC-validated RAR5 archive encryption header. This indicates encrypted archive headers, not malicious intent or execution. Archive contents and password requirements were not verified."
			}
		} else if size < 1<<20 || (size <= 5<<20 && float64(size)/float64(len(data)) <= 0.8) {
			continue
		}
		report.Findings = append(report.Findings, types.MachineCodeFinding{
			RuleID: rule, Category: "format", Assessment: "inventory",
			Severity: "info", Confidence: "high", Title: title, Description: desc,
			Evidence: fmt.Sprintf("overlay_offset=%#x overlay_size=%d", off, size), FileOffset: &off,
		})
	}
}

// rar5OverlayAt validates the first RAR5 header. CRC32 covers the size VINT
// and the header body; the size itself starts after the four-byte checksum.
// Archive-wide header encryption uses an initial type-4 header, not a flag
// in the common header. This deliberately does not interpret file-level
// encryption records, decrypt anything, or claim the entire archive is valid.
func rar5OverlayAt(data []byte) (isRar5, encrypted bool) {
	const magic = "Rar!\x1a\x07\x01\x00"
	if len(data) < len(magic)+4 || string(data[:len(magic)]) != magic {
		return false, false
	}
	data = data[len(magic):]
	crc := binary.LittleEndian.Uint32(data)
	data = data[4:]
	size, n := readRarVint(data)
	if n == 0 || n > 3 || size < 3 || size > uint64(len(data)-n) || crc32.ChecksumIEEE(data[:n+int(size)]) != crc {
		return false, false
	}
	body := data[n : n+int(size)]
	take := func() (uint64, bool) {
		v, used := readRarVint(body)
		body = body[used:]
		return v, used != 0
	}
	typ, ok := take()
	if !ok {
		return false, false
	}
	flags, ok := take()
	if !ok || flags&2 != 0 { // Neither first-header type has a data area.
		return false, false
	}
	switch typ {
	case 1: // Archive (main) header.
		var extra uint64
		if flags&1 != 0 {
			if extra, ok = take(); !ok || extra > uint64(len(body)) {
				return false, false
			}
		}
		body = body[:len(body)-int(extra)]
		archiveFlags, ok := take()
		if !ok {
			return false, false
		}
		if archiveFlags&2 != 0 { // Volume number is present.
			if _, ok := take(); !ok {
				return false, false
			}
		}
		return len(body) == 0, false
	case 4: // Archive encryption header, before the encrypted main header.
		if flags != 0 {
			return false, false
		}
		version, verOK := take()
		encFlags, flagsOK := take()
		if !verOK || version != 0 || !flagsOK || encFlags&^1 != 0 {
			return false, false
		}
		want := 1 + 16 // KDF count and salt.
		if encFlags&1 != 0 {
			want += 12 // Password check and checksum.
		}
		// Following encrypted header has a 16-byte IV and at least one block.
		valid := len(body) == want && len(data)-n-int(size) >= 32
		return valid, valid
	}
	return false, false
}

func readRarVint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		if i == 9 && b[i] > 1 {
			return 0, 0
		}
		v |= uint64(b[i]&0x7f) << (7 * i)
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}

// nativeSecretsToFindings converts offline-classifier secret findings into
// machine-code findings so they ride the standalone JSON + Markdown report.
func nativeSecretsToFindings(secrets []types.ArtifactFinding) []types.MachineCodeFinding {
	out := make([]types.MachineCodeFinding, 0, len(secrets))
	for _, sf := range secrets {
		f := types.MachineCodeFinding{
			Category:    "EMBEDDED_SECRET",
			Severity:    sf.Severity.String(),
			Title:       "Embedded credential",
			Description: sf.Reason,
			Evidence:    sf.Payload,
		}
		if sf.PayloadFull != "" {
			f.PayloadFull = &sf.PayloadFull
		}
		out = append(out, f)
	}
	return out
}

const nativeStaticAnalysisNote = "Limited static analysis: headers, hardening, imports, strings and selected instruction patterns. General control/data flow and runtime behavior are not analyzed; the score summarizes detected indicators and does not establish safety."

// nativeScanWithFallback preserves whether Rust ran for Rust-only deduplication.
func nativeScanWithFallback(data []byte) (*apkloader.NativeScanReport, bool, []string) {
	if apkloader.IsARMNativeELF(data) {
		return resolveNativeScan(data, nil, nil)
	}
	scan, err := apkloader.ScanNativeWithRust(data)
	return resolveNativeScan(data, scan, err)
}

func resolveNativeScan(data []byte, scan *apkloader.NativeScanReport, err error) (*apkloader.NativeScanReport, bool, []string) {
	if apkloader.IsARMNativeELF(data) {
		if goScan, ok := apkloader.AnalyzeNativeGo(data); ok && goScan != nil {
			return goScan, false, []string{"Using the Go ARM engine (ARM, Thumb and AArch64).", nativeStaticAnalysisNote}
		}
	}
	if err == nil && scan != nil {
		apkloader.RefineNativePE(scan, data)
		return scan, true, []string{nativeStaticAnalysisNote}
	}
	reason := "Rust native scanner returned no result"
	if err != nil {
		reason = "Rust native scanner unavailable: " + err.Error()
	}
	if fallback, ok := apkloader.AnalyzeNativeGo(data); ok && fallback != nil {
		return fallback, false, []string{reason, "Using the Go native analyzer.", nativeStaticAnalysisNote}
	}
	return nil, false, []string{reason, "Go native analyzer did not recognize this file."}
}

// applyNativeScan copies one native scan into a machine-code report. Shared
// by the standalone and side-car flows so JSON, CLI and Markdown always see
// the same data, including the structured PE and .NET sections.
func applyNativeScan(report *types.MachineCodeReport, scan *apkloader.NativeScanReport) {
	if scan == nil {
		return
	}
	report.Format = scan.TargetFormat
	report.ScannerVersion = scan.ScannerVersion
	report.AnalysisScope = "static-heuristics"
	report.Arch = scan.TargetArch
	report.Score = scan.Score
	report.Verdict = scan.Verdict
	report.CodeAnalysis = scan.CodeAnalysis
	report.Hardening = types.MachineCodeHardening{
		NX:            scan.Hardening.NX,
		PIE:           scan.Hardening.PIE,
		Relro:         scan.Hardening.Relro,
		StackCanary:   scan.Hardening.StackCanary,
		FortifySource: scan.Hardening.FortifySource,
		Stripped:      scan.Hardening.Stripped,
		WxSections:    scan.Hardening.WxSections,
	}
	for _, f := range scan.Findings {
		report.Findings = append(report.Findings, types.MachineCodeFinding{
			RuleID:        "native." + f.ID,
			Category:      f.Category,
			Assessment:    f.Assessment,
			Severity:      f.Severity,
			Confidence:    f.Confidence,
			Title:         f.Title,
			Description:   f.Description,
			Evidence:      f.Evidence,
			EvidenceItems: apkloader.NativeContextEvidence(f.ContextReferences, report.Target),
			CWE:           f.CWE,
			Remediation:   f.Remediation,
			FileOffset:    f.FileOffset,
			Payload:       f.Payload,
		})
	}
	report.PE = scan.PE
	report.DotNet = scan.DotNet
	report.Statistics = computeMachineCodeStats(scan)
}

func computeMachineCodeStats(scan *apkloader.NativeScanReport) types.MachineCodeStatistics {
	var findings []types.MachineCodeFinding
	if scan != nil {
		for _, f := range scan.Findings {
			findings = append(findings, types.MachineCodeFinding{Category: f.Category, Severity: f.Severity, CWE: f.CWE, Payload: f.Payload})
		}
	}
	return machineCodeFindingStats(findings)
}

func machineCodeFindingStats(findings []types.MachineCodeFinding) types.MachineCodeStatistics {
	stats := types.MachineCodeStatistics{TotalFindings: len(findings), BySeverity: map[string]int{}, ByCategory: map[string]int{}}
	for _, f := range findings {
		if sev := strings.TrimSpace(f.Severity); sev != "" {
			stats.BySeverity[sev]++
		}
		if cat := strings.TrimSpace(f.Category); cat != "" {
			stats.ByCategory[cat]++
		}
		if f.CWE != nil && *f.CWE != "" {
			stats.WithCWE++
		}
		if f.Payload != nil && *f.Payload != "" {
			stats.WeaponizedPayloads++
		}
	}
	return stats
}

func writeMachineCodeReports(report *types.MachineCodeReport, dir string) error {
	report.Statistics = machineCodeFindingStats(report.Findings)
	jsonPath := filepath.Join(dir, "machine_code.json")
	jsonBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal machine-code json: %w", err)
	}
	if err := os.WriteFile(jsonPath, jsonBytes, 0o644); err != nil {
		return fmt.Errorf("write machine-code json: %w", err)
	}

	mdPath := filepath.Join(dir, "MACHINE_CODE.md")
	if err := os.WriteFile(mdPath, []byte(renderMachineCodeMarkdown(report)), 0o644); err != nil {
		return fmt.Errorf("write machine-code md: %w", err)
	}
	return nil
}

func renderMachineCodeMarkdown(r *types.MachineCodeReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Machine-Code Analysis\n\n")
	fmt.Fprintf(&b, "- **Target**: `%s`\n", r.Target)
	fmt.Fprintf(&b, "- **Size**: %d bytes\n", r.Size)
	fmt.Fprintf(&b, "- **Format**: %s\n", emptyOrDash(r.Format))
	fmt.Fprintf(&b, "- **Architecture**: %s\n", emptyOrDash(r.Arch))
	fmt.Fprintf(&b, "- **Verdict**: %s\n", emptyOrDash(r.Verdict))
	fmt.Fprintf(&b, "- **Risk score**: %d / 100\n", r.Score)
	fmt.Fprintf(&b, "- **Engine**: Mega-Analyzer %s\n", r.EngineVersion)
	if r.ScannerVersion != "" {
		fmt.Fprintf(&b, "- **Scanner**: %s\n", r.ScannerVersion)
	}
	if r.AnalysisScope != "" {
		fmt.Fprintf(&b, "- **Analysis scope**: %s\n", r.AnalysisScope)
	}
	fmt.Fprintf(&b, "- **Generated**: %s\n\n", r.GeneratedAt.Format(time.RFC3339))

	if len(r.Notes) > 0 {
		b.WriteString("## Notes\n\n")
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Hardening posture\n\n")
	b.WriteString("| Mitigation | Status |\n|---|---|\n")
	if r.PE != nil || strings.EqualFold(r.Format, "pe") || strings.EqualFold(r.Format, "pe-dotnet") {
		cfgStatus := "unknown"
		authenticode := "unknown"
		if r.PE != nil {
			cfgStatus = "missing"
			if r.PE.CFGEnabled() {
				cfgStatus = "enabled"
			}
			if r.PE.Signature.Status != "" {
				authenticode = signatureStatusLabel(r.PE.Signature.Status)
			}
		}
		fmt.Fprintf(&b, "| DEP / NX | %s |\n", boolPtrStatus(r.Hardening.NX))
		fmt.Fprintf(&b, "| ASLR (DYNAMICBASE) | %s |\n", boolPtrStatus(r.Hardening.PIE))
		fmt.Fprintf(&b, "| CFG (Guard CF) | %s |\n", cfgStatus)
		fmt.Fprintf(&b, "| Stack canary (/GS) | %s |\n", boolPtrStatus(r.Hardening.StackCanary))
		fmt.Fprintf(&b, "| Authenticode | %s |\n", authenticode)
	} else {
		fmt.Fprintf(&b, "| NX / DEP | %s |\n", boolPtrStatus(r.Hardening.NX))
		fmt.Fprintf(&b, "| PIE / ASLR | %s |\n", boolPtrStatus(r.Hardening.PIE))
		fmt.Fprintf(&b, "| RELRO | %s |\n", emptyOrDash(r.Hardening.Relro))
		fmt.Fprintf(&b, "| Stack canary | %s |\n", boolPtrStatus(r.Hardening.StackCanary))
		fmt.Fprintf(&b, "| FORTIFY_SOURCE | %s |\n", boolPtrStatus(r.Hardening.FortifySource))
	}
	fmt.Fprintf(&b, "| Stripped | %s |\n", boolPtrStatus(r.Hardening.Stripped))
	fmt.Fprintf(&b, "| W^X violations | %d |\n\n", r.Hardening.WxSections)

	renderMachineCodePESection(&b, r.PE)
	renderMachineCodeDotNetSection(&b, r.DotNet)
	renderMachineCodeARMSection(&b, r.CodeAnalysis)

	if len(r.CrackPoints) > 0 {
		b.WriteString("## Crack points\n\n")
		b.WriteString("| Gate | Category | Confidence | Suggestion |\n|---|---|---|---|\n")
		for _, cp := range r.CrackPoints {
			fmt.Fprintf(&b, "| %s | %s | %.2f | %s |\n",
				emptyOrDash(cp.Method), emptyOrDash(cp.Category), cp.Confidence, emptyOrDash(cp.Suggestion))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Statistics\n\n")
	fmt.Fprintf(&b, "- Findings: **%d**\n", r.Statistics.TotalFindings)
	fmt.Fprintf(&b, "- With CWE: %d\n", r.Statistics.WithCWE)
	fmt.Fprintf(&b, "- Weaponized payloads: %d\n\n", r.Statistics.WeaponizedPayloads)

	if len(r.Statistics.BySeverity) > 0 {
		b.WriteString("### By severity\n\n")
		for sev, count := range r.Statistics.BySeverity {
			fmt.Fprintf(&b, "- %s — %d\n", sev, count)
		}
		b.WriteString("\n")
	}

	if len(r.Statistics.ByCategory) > 0 {
		b.WriteString("### By category\n\n")
		for cat, count := range r.Statistics.ByCategory {
			fmt.Fprintf(&b, "- %s — %d\n", cat, count)
		}
		b.WriteString("\n")
	}

	if len(r.Findings) == 0 {
		b.WriteString("## Findings\n\n_No findings produced._\n")
		return b.String()
	}

	b.WriteString("## Findings\n\n")
	for i, f := range r.Findings {
		fmt.Fprintf(&b, "### %d. %s\n\n", i+1, emptyOrDash(f.Title))
		fmt.Fprintf(&b, "- **Category**: %s\n", emptyOrDash(f.Category))
		if f.Assessment != "" {
			fmt.Fprintf(&b, "- **Assessment**: %s\n", f.Assessment)
		}
		fmt.Fprintf(&b, "- **Severity**: %s\n", emptyOrDash(f.Severity))
		fmt.Fprintf(&b, "- **Confidence**: %s\n", emptyOrDash(f.Confidence))
		if f.CWE != nil && *f.CWE != "" {
			fmt.Fprintf(&b, "- **CWE**: %s\n", *f.CWE)
		}
		if f.FileOffset != nil {
			fmt.Fprintf(&b, "- **Offset**: 0x%x\n", *f.FileOffset)
		}
		if f.Description != "" {
			fmt.Fprintf(&b, "\n%s\n\n", f.Description)
		}
		if f.Evidence != "" {
			fmt.Fprintf(&b, "Evidence: `%s`\n\n", f.Evidence)
		}
		if f.Remediation != nil && *f.Remediation != "" {
			fmt.Fprintf(&b, "Remediation: %s\n\n", *f.Remediation)
		}
	}
	return b.String()
}

// renderMachineCodePESection projects the structured PE analysis into the
// standalone Markdown report: sections, entry point, TLS, overlay and the
// offline signature state. The same data rides machine_code.json untouched.
func renderMachineCodePESection(b *strings.Builder, pe *peinspect.Metadata) {
	if pe == nil {
		return
	}
	b.WriteString("## PE structure\n\n")
	fmt.Fprintf(b, "- **Entry point**: RVA 0x%x (VA 0x%x, section %s)\n",
		pe.EntryPointRVA, pe.EntryPointVA, emptyOrDash(pe.EntryPointSection))
	fmt.Fprintf(b, "- **TLS callbacks**: %d (%s)\n", pe.TLSCallbacks, emptyOrDash(pe.TLSStatus))
	fmt.Fprintf(b, "- **Overlay**: %d bytes\n", pe.OverlaySize)
	fmt.Fprintf(b, "- **Analysis**: %s\n", emptyOrDash(pe.AnalysisStatus))
	if len(pe.Sections) > 0 {
		b.WriteString("\n| Section | Permissions | Virtual size | File size |\n|---|---|---|---|\n")
		for _, s := range pe.Sections {
			fmt.Fprintf(b, "| %s | %s | 0x%x | 0x%x |\n", s.Name, s.Permissions, s.VirtualSize, s.RawSize)
		}
		b.WriteString("\n")
	}
	sig := pe.Signature
	fmt.Fprintf(b, "- **Signature**: %s / integrity %s", emptyOrDash(signatureStatusLabel(sig.Status)), emptyOrDash(sig.Integrity))
	if sig.Signer != "" {
		fmt.Fprintf(b, " by %s", sig.Signer)
	}
	b.WriteString("\n")
	if sig.Verification != "" {
		fmt.Fprintf(b, "- **Verification**: %s\n", sig.Verification)
	}
	if sig.Note != "" {
		fmt.Fprintf(b, "- **Signature note**: %s\n", sig.Note)
	}
	for _, d := range pe.Diagnostics {
		fmt.Fprintf(b, "- **Diagnostic**: %s\n", d)
	}
	b.WriteString("\n")
}

// renderMachineCodeDotNetSection projects the CLI metadata summary with IL
// callsites. The callsite table is display-capped; the JSON report always
// carries the full list.
func renderMachineCodeDotNetSection(b *strings.Builder, dn *peinspect.DotNetInfo) {
	if dn == nil || !dn.IsDotNet {
		return
	}
	b.WriteString("## .NET assembly\n\n")
	pkt := "null"
	if dn.PublicKeyToken != "" {
		pkt = dn.PublicKeyToken
	}
	fmt.Fprintf(b, "- **Assembly**: %s, Version=%s, Culture=%s, PublicKeyToken=%s\n",
		emptyOrDash(dn.AssemblyName), emptyOrDash(dn.AssemblyVersion), emptyOrDash(dn.Culture), pkt)
	if dn.EntryPoint != "" {
		fmt.Fprintf(b, "- **Entry point**: %s\n", dn.EntryPoint)
	}
	if dn.TargetFramework != "" {
		fmt.Fprintf(b, "- **Target framework**: %s\n", dn.TargetFramework)
	}
	trunc := ""
	if dn.ILTruncated {
		trunc = " (truncated at cap)"
	}
	fmt.Fprintf(b, "- **IL**: %d methods walked, %d callsites%s\n", dn.ILMethodsWalked, len(dn.ILCallSites), trunc)
	for _, p := range dn.PInvokes {
		fmt.Fprintf(b, "- **P/Invoke**: %s\n", p)
	}
	for _, h := range dn.DynamicLoadHints {
		fmt.Fprintf(b, "- **Dynamic-load hint**: %s\n", h)
	}
	if len(dn.ILCallSites) > 0 {
		const maxRows = 50
		b.WriteString("\n| Caller | Op | Target |\n|---|---|---|\n")
		for i, cs := range dn.ILCallSites {
			if i >= maxRows {
				fmt.Fprintf(b, "| … | | %d more callsites in machine_code.json |\n", len(dn.ILCallSites)-maxRows)
				break
			}
			fmt.Fprintf(b, "| %s | %s | %s |\n", cs.Caller, cs.Op, cs.Target)
		}
		b.WriteString("\n")
	} else {
		b.WriteString("\n")
	}
}

func boolPtrStatus(b *bool) string {
	switch {
	case b == nil:
		return "unknown"
	case *b:
		return "enabled"
	default:
		return "missing"
	}
}

// signatureStatusLabel maps the peinspect status to the human label: an
// absent embedded signature is "unsigned"; "invalid" stays reserved for a
// present-but-broken signature blob.
func signatureStatusLabel(status string) string {
	if status == "absent" {
		return "unsigned"
	}
	return status
}

func emptyOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

// isNativeBinaryFile requires a recognized native format's magic, regardless
// of its filename. Compiled AXML backups (.xml.bin), generic .bin assets and
// malformed files with native-looking suffixes are not native inventory.
// Shared by the standalone-mode detector
// (shouldRunMachineCode) and the APK side-car walk (runMachineCodeSidecar)
// so both catch extensionless native executables (the normal shape of a
// Linux/Android native binary) the same way.
func isNativeBinaryFile(path string) bool {
	if strings.HasSuffix(strings.ToLower(path), ".xml.bin") {
		return false
	}
	return !isKnownNonNativeExtension(path) && HasMachineCodeMagic(path)
}

// shouldRunMachineCode decides whether the App should dispatch to the
// standalone machine-code analysis path INSTEAD OF the regular APK/DEX pipeline.
//
// Standalone mode activates ONLY when the target is a raw native binary file.
// When the target is an APK, directory, or DEX file, the flag --scan-native
// is treated as an opt-in side-car scan that runs inside the normal pipeline.
//
// Activation rules:
//  1. Target is a regular file with recognized native magic → standalone flow.
//  2. Otherwise (APK / directory / DEX) → return false so the normal pipeline
//     handles it; --scan-native will trigger a post-analysis .so scan.
func (a *App) shouldRunMachineCode() bool {
	if a == nil || a.opts == nil || a.opts.Target == "" {
		return false
	}
	info, err := os.Stat(a.opts.Target)
	if err != nil || info.IsDir() {
		return false
	}
	if a.opts.MachineCode {
		return true
	}
	// Even if --scan-native was passed, do NOT bypass the APK pipeline
	// when the target is an APK or directory.
	return isNativeBinaryFile(a.opts.Target)
}

// runMachineCodeSidecar scans files with native magic inside targetDir (the
// extracted APK directory) and produces full MachineCodeReports. The reports are written
// to <outputDir>/machine_code/ and also returned so the caller can attach them
// to the main AnalysisResult.
const maxSidecarNativeBytes = 64 << 20

func (a *App) runMachineCodeSidecar(targetDir, outputDir string) ([]types.MachineCodeReport, error) {
	var reports []types.MachineCodeReport

	if outputDir == "" {
		outputDir = "analysis_output"
	}
	mcDir := filepath.Join(outputDir, "machine_code")

	var soFiles []string
	filepath.Walk(targetDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || !info.Mode().IsRegular() || !isNativeBinaryFile(path) {
			return nil
		}
		soFiles = append(soFiles, path)
		return nil
	})

	if len(soFiles) == 0 {
		return nil, nil
	}
	_ = os.MkdirAll(mcDir, 0o755)

	a.output.Info("═══ Machine-Code side-car scan: %d target file(s) ═══", len(soFiles))
	saveReport := func(report *types.MachineCodeReport) {
		member, err := filepath.Rel(targetDir, report.Target)
		if err != nil || filepath.IsAbs(member) || member == ".." || strings.HasPrefix(member, ".."+string(filepath.Separator)) {
			member = sidecarTarget(report.Target, "", "")
		}
		// Preserve the archive member identity so ABI variants have separate
		// files on disk and no extraction-directory Target leaks into sidecars.
		soDir := filepath.Join(mcDir, strings.TrimSuffix(member, filepath.Ext(member)))
		_ = os.MkdirAll(soDir, 0o755)
		diskReport := *report
		diskReport.Target = filepath.ToSlash(member)
		diskReport.Findings = append([]types.MachineCodeFinding(nil), report.Findings...)
		for i := range diskReport.Findings {
			diskReport.Findings[i].EvidenceItems = append([]finding.Evidence(nil), report.Findings[i].EvidenceItems...)
			for j := range diskReport.Findings[i].EvidenceItems {
				diskReport.Findings[i].EvidenceItems[j].Location.File = diskReport.Target
			}
		}
		diskReport.Notes = append([]string(nil), report.Notes...)
		for i := range diskReport.Notes {
			diskReport.Notes[i] = strings.ReplaceAll(diskReport.Notes[i], report.Target, diskReport.Target)
		}
		_ = writeMachineCodeReports(&diskReport, soDir)
		reports = append(reports, *report)
	}

	for _, soPath := range soFiles {
		info, _ := os.Stat(soPath)
		var size int64
		if info != nil {
			size = info.Size()
		}

		report := types.MachineCodeReport{
			GeneratedAt:   time.Now(),
			EngineVersion: Version,
			Target:        soPath,
			Size:          size,
			Statistics: types.MachineCodeStatistics{
				BySeverity: map[string]int{},
				ByCategory: map[string]int{},
			},
		}
		data, err := boundedfile.ReadFile(soPath, maxSidecarNativeBytes)
		if err != nil {
			report.Verdict = "skipped"
			report.Notes = append(report.Notes, fmt.Sprintf("Analysis coverage incomplete: native scan skipped; bounded read limit is %d bytes: %v", maxSidecarNativeBytes, err))
			saveReport(&report)
			a.output.Warning("native side-car scan skipped %s: %v", soPath, err)
			continue
		}

		scan, rustRan, notes := nativeScanWithFallback(data)
		report.Notes = append(report.Notes, notes...)
		report.Verdict = "unavailable"
		applyNativeScan(&report, scan)

		// Crack points + embedded secrets (pure-Go, Rust-free). Numeric-PIN
		// detection only runs here when the Rust scan didn't (see the matching
		// comment in handleMachineCode) to avoid double-reporting.
		report.CrackPoints = apkloader.DetectNativeCrackPoints(data, soPath)
		report.Findings = append(report.Findings, nativeSecretsToFindings(apkloader.NativeSecretFindings(data, soPath, a.opts.MCRevealSecrets, !rustRan))...)
		augmentMachineCodeFindings(&report, data, soPath)

		saveReport(&report)
		a.output.Success("  %s → score %d/100, %d findings", filepath.Base(soPath), report.Score, len(report.Findings))
	}

	return reports, nil
}
