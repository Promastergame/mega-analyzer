package apkloader

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"fmt"
	"iter"
	"regexp"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/crackpoint"
	"mega-analyzer/pkg/internal/fpfilter"
	"mega-analyzer/pkg/internal/secrets"
	"mega-analyzer/pkg/internal/types"
	llmkeys "mega-analyzer/pkg/ml/llm_but_this_ml_lol"
)

// fpValidator reuses the same placeholder/entropy heuristics the APK pipeline
// applies to Match-based findings, as a secondary filter on top of llmkeys —
// it catches placeholder/example/mangled-symbol shapes llmkeys lets through.
var fpValidator = fpfilter.NewSecretValidator()

// contextKeywords are credential-suggestive substrings looked for in the raw
// byte window around a candidate secret. Their presence raises numeric-PIN
// candidates to Medium severity (see numericPinFindings).
var contextKeywords = []string{
	"password", "passwd", "pwd", "api_key", "apikey", "secret",
	"token", "pin", "auth", "credential",
}

// ═══════════════════════════════════════════════════════════════════════════════
// NATIVE CRACK POINTS + OFFLINE SECRET CLASSIFICATION  (Rust-free)
// ═══════════════════════════════════════════════════════════════════════════════
//
// Native binaries (PE/ELF/Mach-O) have no Dalvik CFG, so crack-point detection
// runs over imported/exported symbols and extracted strings via the
// format-agnostic symbol scanner. This works on every build — it does NOT need
// the Rust scan-native bridge. It flags anti-debug / anti-tamper / root /
// license-gate indicators (ptrace, IsDebuggerPresent, /system/bin/su, …).

// DetectNativeCrackPoints scans a native binary's symbols and strings for
// protection gates and returns them in the slim report type.
func DetectNativeCrackPoints(data []byte, binName string) []types.CrackPoint {
	if len(data) == 0 {
		return nil
	}
	finder := crackpoint.NewFinder()
	res := finder.FindCrackPointsInSymbols(nativeSymbolRefs(data, binName), binName, crackpoint.PlatformNative)
	points := convertCrackPoints(res, binName)
	if len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
		points = downgradeSolePEDebuggerImport(points)
	}
	return points
}

// solePEDebuggerSignal marks a PE anti-debug import downgraded to
// inventory treatment (see downgradeSolePEDebuggerImport).
const solePEDebuggerSignal = "sole PE anti-debug import (MSVC CRT routine); no corroborating anti-debug APIs"

// downgradeSolePEDebuggerImport demotes a lone IsDebuggerPresent import
// on a Windows PE to inventory confidence. The MSVC CRT imports
// IsDebuggerPresent itself (__scrt_fastfail / crash handling), so every
// statically linked MSVC binary may exhibit this import without anti-debug
// intent. A second debugger-query import is corroboration of capability,
// not proof of a gate. Generic logging and tamper strings do not count.
func downgradeSolePEDebuggerImport(points []types.CrackPoint) []types.CrackPoint {
	methodLower := func(cp types.CrackPoint) string {
		m := strings.ToLower(cp.Method)
		if i := strings.Index(m, ":"); i >= 0 {
			m = m[:i]
		}
		return m
	}
	for i := range points {
		if points[i].Category != "debug" || methodLower(points[i]) != "isdebuggerpresent" {
			continue
		}
		if slices.Contains(points[i].Evidence, "symbol kind: string") {
			continue // already inventory-treated string evidence
		}
		strong := false
		for _, point := range points {
			if methodLower(point) == "checkremotedebuggerpresent" && slices.Contains(point.Evidence, "symbol kind: import") {
				strong = true
				break
			}
		}
		if strong {
			continue
		}
		points[i].Confidence = min(points[i].Confidence, 0.35)
		points[i].Suggestion = ""
		points[i].PatchRisk = ""
		points[i].Evidence = append(points[i].Evidence, solePEDebuggerSignal)
	}
	return points
}

// NativeSecretFindings runs the offline credential classifier over the binary's
// printable strings, surfacing embedded keys/tokens as artifact findings. When
// reveal is true, findings also carry the unmasked value in PayloadFull; when
// false (the default), only the masked Payload is populated so nothing
// sensitive round-trips through the report unless explicitly requested.
//
// includeNumericPin controls whether the pure-Go short-numeric-PIN heuristic
// (numericPinFindings below) also runs. The Rust scan-native engine's
// scan_numeric_candidates (rust/crates/omnisec-scan-native/src/strings.rs)
// covers the same signal with a superset of the logic here — it additionally
// recovers PINs merged into linker string-tail tables — so callers should
// pass includeNumericPin=true ONLY when the Rust scan did not run (build
// without the cgo bridge, or the scan failed). Running both unconditionally
// used to double-report every short digit run with two different severities.
func NativeSecretFindings(data []byte, binName string, reveal bool, includeNumericPin bool) []types.ArtifactFinding {
	if len(data) == 0 {
		return nil
	}
	var out []types.ArtifactFinding
	seen := make(map[string]bool)
	weak := make(map[string]int)
	isELF := bytes.HasPrefix(data, []byte(elf.ELFMAG))
	symbolRanges := nativeSymbolStringRanges(data)
	goBinary := nativeHasGoMetadata(data)
	for offset, raw := range nativeStringRanges(data, 8) {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) < 12 || len(trimmed) > 512 {
			continue
		}
		key, v, assignment := nativeSecretAssignment(string(trimmed))
		weakIndex, weakDuplicate := weak[v]
		if len(v) < 12 || seen[v] && !(weakDuplicate && assignment) || nativeSecretNoise(v) ||
			isELF && !assignment && (nativeStandaloneIdentifier.MatchString(v) || isPlainGameIdentifier(v)) {
			continue
		}

		inMetadata := nativeStringOffsetInRanges(offset, symbolRanges) || goBinary && nativeGoSymbolName(v) ||
			nativeCredentialMetadata(v) || isCredentialHeaderName(v)
		window := secretContextWindow(data, offset, len(raw), 48)
		cs := llmkeys.ClassifyContext(v, key, window)
		if inMetadata && !cs.IsSecret {
			continue
		}
		if inMetadata || isELF && (cs.Family == "discord" || cs.Family == "telegram" || cs.Family == "mailgun") {
			// Symbol placement and loose family heuristics (e.g. three dot-
			// separated components) are not credential evidence on their own.
			if provider, ok := nativeExactProviderCredential(v); ok {
				cs.Family, cs.Confidence = provider.Provider, provider.Confidence
				cs.Reason = "matches exact provider credential format"
			} else if inMetadata {
				continue
			} else {
				cs.Family, cs.IsSecret = "", false
			}
		}
		structured := false
		switch {
		case cs.IsSecret && cs.Family != "":
			structured = true
		case assignment:
			// Reuse the literal-value checks for generic assignments, including
			// opaque values that have no vendor prefix or credential word.
			generic := secrets.DetectGeneric(key+`="`+v+`"`, "")
			if len(generic) == 0 {
				continue
			}
			cs.Confidence = generic[0].Confidence
			cs.Reason = "literal value in a credential assignment"
			structured = true
		case !cs.IsSecret || cs.Confidence < 0.8:
			continue
		}
		if fp := fpValidator.Validate(&types.Match{Text: v, Context: window}); !fp.IsReal && strings.Contains(fp.Reason, "placeholder") {
			continue
		}
		reason := "Embedded credential detected by offline classifier"
		if cs.Family != "" {
			reason += " (" + cs.Family + " family)"
		}
		severity := crackPointSeverity(cs.Confidence)
		stages := []string{"native", "secret", "llmkeys"}
		if isELF && !structured {
			// Plain CamelCase/snake_case identifiers (game-economy names
			// like Tokens/CoinAmounts) are cut entirely, not downgraded.
			if isPlainGameIdentifier(v) {
				continue
			}
			// The ELF string window can include unrelated linker literals.
			// Entropy and neighboring words do not establish a credential.
			severity = types.SeverityLow
			reason = "Unstructured native string, possible credential (no provider format or literal assignment)"
			weak[v] = len(out)
		} else {
			reason += ". " + cs.Reason
		}
		finding := types.ArtifactFinding{
			Path:     binName,
			Severity: severity,
			Reason:   reason,
			Payload:  maskNativeSecret(v),
			Stages:   stages,
		}
		if reveal {
			finding.PayloadFull = v
		}
		if weakDuplicate {
			out[weakIndex] = finding
			delete(weak, v)
		} else {
			seen[v] = true
			out = append(out, finding)
		}
	}
	if includeNumericPin {
		out = append(out, numericPinFindings(data, binName, seen, reveal)...)
	}
	return out
}

func nativeExactProviderCredential(value string) (secrets.ProviderFinding, bool) {
	for _, finding := range secrets.DetectProviders(value, "") {
		if finding.Provider != "generic" && finding.Value == value {
			return finding, true
		}
	}
	return secrets.ProviderFinding{}, false
}

func isCredentialHeaderName(value string) bool {
	if !strings.HasPrefix(value, "x-") {
		return false
	}
	parts := strings.Split(value[2:], "-")
	if len(parts) < 2 {
		return false
	}
	switch parts[len(parts)-1] {
	case "key", "token", "secret", "authorization":
	default:
		return false
	}
	for _, part := range parts {
		if part == "" || strings.IndexFunc(part, func(c rune) bool { return c < 'a' || c > 'z' }) >= 0 {
			return false
		}
	}
	return true
}

// maxNumericPinFindings caps the fallback numeric-PIN heuristic so a binary
// dense with short digit runs (version strings, offsets, build IDs) cannot
// blow up the report. Mirrors MAX_NUMERIC_FINDINGS in the Rust counterpart.
const maxNumericPinFindings = 16

var plainIdentifierRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]+$`)

// isPlainGameIdentifier reports whether v looks like a hand-written
// CamelCase/snake_case identifier (game economy counters, config keys)
// rather than a random credential payload: identifier charset, short
// enough to be a name, and structured (underscore, digit, or a
// lower→upper camel transition).
func isPlainGameIdentifier(v string) bool {
	if len(v) >= 32 || !plainIdentifierRe.MatchString(v) {
		return false
	}
	// A long mixed-case/digit tail after the last underscore is payload,
	// not a hand-written name (auth_token_Vq7aX2f… is a credential).
	if idx := strings.LastIndex(v, "_"); idx >= 0 {
		tail := v[idx+1:]
		var td, tu, tl bool
		for _, c := range tail {
			td = td || (c >= '0' && c <= '9')
			tu = tu || (c >= 'A' && c <= 'Z')
			tl = tl || (c >= 'a' && c <= 'z')
		}
		if len(tail) >= 10 && td && tu && tl {
			return false
		}
	}
	hasDigit, hasUpper, hasLower, hasUnderscore, camel := false, false, false, false, false
	prevLower := false
	for _, c := range v {
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
			if prevLower {
				camel = true
			}
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c == '_':
			hasUnderscore = true
		}
		prevLower = c >= 'a' && c <= 'z'
	}
	return hasUnderscore || camel || (hasDigit && hasUpper && hasLower)
}

// numericPinAssignmentRe matches an explicit pin/pass assignment in the
// same string, e.g. "pin=1234" — the evidence a credential keyword merely
// sitting in the same .rodata string table is not.
var numericPinAssignmentRe = regexp.MustCompile(`(?i)\b(pin|pass(word)?|passwd|pwd|passcode|secret)\b\s*[:=]\s*\d{3,8}`)

// numericPinFindings scans standalone numeric strings (3-8 digits, isolated
// by non-printable bytes rather than embedded in a longer identifier) as
// PIN/password candidates. A bare digit run is far too common on its own
// (build IDs, offsets, version numbers) to flag above Low severity; it is
// only raised to Medium when a credential-suggestive keyword sits in the
// surrounding byte window — matching the Rust engine's severity policy for
// the same signal (scan_numeric_candidates in strings.rs) so a binary
// doesn't get a different verdict depending on whether it was built with
// the cgo bridge.
//
// This is a fallback-only heuristic (see includeNumericPin on
// NativeSecretFindings): unlike the Rust implementation it does not attempt
// linker string-tail-merge recovery, so it is strictly less capable and
// should not run alongside the Rust scan.
func numericPinFindings(data []byte, binName string, seen map[string]bool, reveal bool) []types.ArtifactFinding {
	var out []types.ArtifactFinding
	var skipped int
	isELF := bytes.HasPrefix(data, []byte(elf.ELFMAG))
	noisySections := nativePENumericNoiseRanges(data)
	for offset, raw := range nativeStringRanges(data, 4) {
		if len(raw) > 8 || !isAllDigits(string(raw)) {
			continue
		}
		v := string(raw)
		if seen[v] {
			continue
		}
		// Three-digit runs are version/build constants, and a run with fewer
		// than three distinct digits (0300, 1111) is not PIN material either.
		// Both were noise on stripped game engines (222/333/999/0300).
		if distinctDigits(v) < 3 {
			continue
		}
		// Digit runs inside encrypted/packed regions (window entropy
		// >= 7.2) are chance ASCII, not PIN literals - hundreds of them
		// fire on packed game binaries. Mirrors the Rust gate.
		lo := max(0, offset-512)
		hi := min(len(data), offset+len(v)+512)
		if nativeStringOffsetInRanges(offset, noisySections) || hi > lo && shannonEntropy(data[lo:hi]) >= 7.2 {
			continue
		}
		window := secretContextWindow(data, offset, len(v), 48)
		credentialContext := hasContextKeyword(window)
		if isELF && !numericPinAssignmentRe.MatchString(window) {
			// In ELF string tables a keyword within 48 bytes is usually a
			// neighbouring linker literal, not this number's label.
			continue
		}
		seen[v] = true
		if len(out) >= maxNumericPinFindings {
			skipped++
			continue
		}
		// Without a credential keyword this is just a numeric literal: keep it
		// as inventory on other formats. Only corroborated runs are reported at Medium.
		sev := types.SeverityInfo
		reason := "Standalone numeric literal, weak PIN/password candidate (no credential context)"
		stages := []string{"native", "secret", "numeric-pin", "inventory"}
		if credentialContext {
			sev = types.SeverityMedium
			reason = "Standalone numeric string near a credential-suggestive keyword — likely PIN/password"
			stages = []string{"native", "secret", "numeric-pin"}
		}
		finding := types.ArtifactFinding{
			Path:     binName,
			Severity: sev,
			Reason:   reason,
			Payload:  maskNativeSecret(v),
			Stages:   stages,
		}
		if reveal {
			finding.PayloadFull = v
		}
		out = append(out, finding)
	}
	if skipped > 0 {
		out = append(out, types.ArtifactFinding{
			Path:     binName,
			Severity: types.SeverityInfo,
			Reason:   fmt.Sprintf("%d additional numeric-PIN candidate(s) omitted to keep the report readable (cap: %d)", skipped, maxNumericPinFindings),
			Stages:   []string{"native", "secret", "numeric-pin", "truncated"},
		})
	}
	return out
}

// The local entropy window can include zero padding or neighbouring sections
// at an edge. Also reject candidates in bounded, high-entropy PE sections.
func nativePENumericNoiseRanges(data []byte) []nativeByteRange {
	if !bytes.HasPrefix(data, []byte("MZ")) {
		return nil
	}
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	defer f.Close()
	var ranges []nativeByteRange
	budget := uint64(len(data)) // avoid rescanning arbitrarily overlapping sections
	for _, section := range f.Sections {
		start, size := uint64(section.Offset), uint64(section.Size)
		end := start + size
		if size < 512 || end > uint64(len(data)) || size > budget {
			continue
		}
		budget -= size
		if shannonEntropy(data[start:end]) >= 7.2 {
			ranges = append(ranges, nativeByteRange{start, end})
		}
	}
	return ranges
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// distinctDigits counts how many different digit characters s contains. A
// short numeric literal with low diversity (0300, 1111) is a constant, not a
// PIN; real PINs almost always mix at least three distinct digits.
func distinctDigits(s string) int {
	var seen [10]bool
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			continue
		}
		if !seen[c-'0'] {
			seen[c-'0'] = true
			n++
		}
	}
	return n
}

// strOcc is a printable string extracted from raw bytes together with the
// byte offset it started at, needed for context-window proximity checks.
type strOcc struct {
	val    string
	offset int
}

// extractStringOccurrences is like extractStrings but also records each
// string's starting byte offset.
func extractStringOccurrences(data []byte, minLen int) []strOcc {
	var out []strOcc
	for offset, raw := range nativeStringRanges(data, minLen) {
		out = append(out, strOcc{val: string(raw), offset: offset})
	}
	return out
}

// nativeStringRanges yields printable ASCII runs without copying the binary or
// retaining an occurrence table. The borrowed bytes are valid while data is
// unchanged; consumers copy only the strings their checks actually need.
func nativeStringRanges(data []byte, minLen int) iter.Seq2[int, []byte] {
	return func(yield func(int, []byte) bool) {
		start, length := 0, 0
		for i, b := range data {
			if b >= 0x20 && b < 0x7f {
				if length == 0 {
					start = i
				}
				length++
				continue
			}
			if length >= minLen && !yield(start, data[start:start+length]) {
				return
			}
			length = 0
		}
		if length >= minLen {
			yield(start, data[start:start+length])
		}
	}
}

// secretContextWindow returns up to windowBytes of raw text on either side of
// [offset, offset+length), with non-printable bytes replaced by spaces, for
// use as both the llmkeys.ClassifyContext surrounding text and the local
// keyword-proximity check.
func secretContextWindow(data []byte, offset, length, windowBytes int) string {
	lo := offset - windowBytes
	if lo < 0 {
		lo = 0
	}
	hi := offset + length + windowBytes
	if hi > len(data) {
		hi = len(data)
	}
	raw := data[lo:hi]
	b := make([]byte, len(raw))
	for i, c := range raw {
		if c >= 0x20 && c < 0x7f {
			b[i] = c
		} else {
			b[i] = ' '
		}
	}
	return string(b)
}

func hasContextKeyword(window string) bool {
	low := strings.ToLower(window)
	for _, kw := range contextKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// nativeSymbolRefs collects imported symbols, exported/dynamic symbols, linked
// libraries and printable strings as crack-point symbols. Symbol extraction is
// best-effort per format; string extraction always runs (so unparseable or fat
// binaries still yield string-based gates like jailbreak markers).
func nativeSymbolRefs(data []byte, binName string) []crackpoint.SymbolRef {
	var syms []crackpoint.SymbolRef
	goBinary := nativeHasGoMetadata(data)
	var sentryNDK bool
	add := func(name string, kind crackpoint.SymbolKind) {
		name = strings.TrimSpace(name)
		if name == "" || goBinary && nativeGoSymbolName(name) {
			return
		}
		// Sentry crash handlers inspect other processes with ptrace. The
		// generic symbol remains INFO native inventory, but is not a located
		// application protection gate or a candidate for neutralisation.
		if sentryNDK && nativeImportName(name) == "ptrace" {
			return
		}
		syms = append(syms, crackpoint.SymbolRef{Name: name, Kind: kind, Class: binName, Raw: name})
	}

	switch {
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}):
		if f, err := elf.NewFile(bytes.NewReader(data)); err == nil {
			dyn, dynErr := f.DynamicSymbols()
			sentryNDK = dynErr == nil && nativeSentryNDKExports(dyn)
			if imps, err := f.ImportedSymbols(); err == nil {
				for _, s := range imps {
					add(s.Name, crackpoint.SymbolImport)
				}
			}
			if dynErr == nil {
				for _, s := range dyn {
					add(s.Name, crackpoint.SymbolExport)
				}
			}
			f.Close()
		}
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		if f, err := pe.NewFile(bytes.NewReader(data)); err == nil {
			if imps, err := f.ImportedSymbols(); err == nil {
				for _, s := range imps {
					add(s, crackpoint.SymbolImport)
				}
			}
			f.Close()
		}
	case isMachOMagic(data):
		if f, err := macho.NewFile(bytes.NewReader(data)); err == nil {
			if imps, err := f.ImportedSymbols(); err == nil {
				for _, s := range imps {
					add(s, crackpoint.SymbolImport)
				}
			}
			if libs, err := f.ImportedLibraries(); err == nil {
				for _, l := range libs {
					add(l, crackpoint.SymbolDylib)
				}
			}
			f.Close()
		}
	}

	symbolRanges := nativeSymbolStringRanges(data)
	for offset, raw := range nativeStringRanges(data, 5) {
		if len(raw) > 200 || nativeStringOffsetInRanges(offset, symbolRanges) {
			continue
		}
		s := string(raw)
		if strings.HasPrefix(s, "~~D8{") || goBinary && !nativeGoProtectionString(s) {
			continue
		}
		add(s, crackpoint.SymbolString)
	}
	return syms
}

// convertCrackPoints maps the crackpoint engine result into []types.CrackPoint.
func convertCrackPoints(res *crackpoint.AnalysisResult, file string) []types.CrackPoint {
	if res == nil || len(res.CrackPoints) == 0 {
		return nil
	}
	out := make([]types.CrackPoint, 0, len(res.CrackPoints))
	for _, cp := range res.CrackPoints {
		confidence, suggestion, patchRisk := cp.Confidence, cp.SuggestedAction, cp.PatchRisk
		if slices.Contains(cp.Signals, "symbol kind: string") {
			confidence, suggestion, patchRisk = 0.35, "", ""
		}
		out = append(out, types.CrackPoint{
			Location:   types.SourceLocation{File: file, Method: cp.MethodName},
			ClassName:  cp.ClassName,
			Method:     cp.MethodName,
			Category:   cp.Category,
			Confidence: confidence,
			Impact:     cp.Impact,
			Suggestion: suggestion,
			PatchRisk:  patchRisk,
			Evidence:   cp.Signals,
		})
	}
	return out
}

// crackPointSeverity maps a crack-point confidence to an artifact severity.
func crackPointSeverity(confidence float64) types.Severity {
	switch {
	case confidence >= 0.85:
		return types.SeverityHigh
	case confidence >= 0.6:
		return types.SeverityMedium
	default:
		return types.SeverityLow
	}
}

func maskNativeSecret(s string) string {
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + strings.Repeat("*", 6) + s[len(s)-2:]
}

// CrackPointArtifact renders a crack point as a compact artifact finding
// so it surfaces in reports even when result.CrackPoint is not built.
// Exported for the standalone machine-code report path in cmd/analyzer.
func CrackPointArtifact(cp types.CrackPoint, stage string) types.ArtifactFinding {
	return crackPointArtifact(cp, stage)
}

// crackPointArtifact renders a crack point as a compact artifact finding so it
// surfaces in reports even when result.CrackPoint is not built.
func crackPointArtifact(cp types.CrackPoint, stage string) types.ArtifactFinding {
	if isNativeProtectionString(cp) {
		return types.ArtifactFinding{
			Path: cp.Location.File, Severity: types.SeverityInfo, Payload: cp.Method,
			Reason: fmt.Sprintf("Native protection string [%s]: %s", cp.Category, cp.Method),
			Stages: []string{stage, "protection_string"},
		}
	}
	return types.ArtifactFinding{
		Path:     cp.Location.File,
		Severity: crackPointSeverity(cp.Confidence),
		Reason: fmt.Sprintf("Crack point [%s]: %s (confidence %.2f) — %s",
			cp.Category, cp.Method, cp.Confidence, cp.Suggestion),
		Stages: []string{stage, "crackpoint"},
	}
}

func isNativeProtectionString(cp types.CrackPoint) bool {
	return slices.Contains(cp.Evidence, "symbol kind: string") ||
		slices.Contains(cp.Evidence, solePEDebuggerSignal)
}
