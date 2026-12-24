// pkg/internal/pipeline/vuln_dynload_smali.go
//
// AST-based dynamic code loading detection (audit item P2-10).
//
// Before this detector the pipeline only had (a) byte heuristics that flag
// the mere string "DexClassLoader" as malware-level critical (massive false
// positives — hot-patch frameworks use it legitimately) and (b) the dlopen
// obfuscation detector, which only catches StringBuilder-assembled
// loadLibrary names with 2+ appends.
//
// This detector resolves the ACTUAL operand of each load call site:
//
//   - DexClassLoader / PathClassLoader <init>: resolved shared-storage path
//     is a conditional code-injection vulnerability; unresolved operands are
//     prioritized for source review, and private literal paths stay silent.
//   - InMemoryDexClassLoader <init>: a review observation until an untrusted
//     source of the ByteBuffer is independently established.
//   - System.load / Runtime.load: resolved external paths retain conditional
//     code-injection risk; computed paths need provenance review.
//   - System.loadLibrary / Runtime.loadLibrary: computed names remain review
//     observations; literal names are ordinary JNI and stay silent.

package pipeline

import (
	pathpkg "path"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Shared-storage prefixes whose write access needs platform/context review.
var dynLoadWorldWritable = []string{
	"/sdcard", "mnt/sdcard", "/storage/emulated", "/mnt/media_rw",
}

type VulnDynamicLoadDetector struct{}

func NewVulnDynamicLoadDetector() *VulnDynamicLoadDetector {
	return &VulnDynamicLoadDetector{}
}

func (d *VulnDynamicLoadDetector) Name() string { return "vuln_dynamic_load" }

func (d *VulnDynamicLoadDetector) SupportsFile(fileType types.FileType, _ string) bool {
	return fileType == types.FileTypeSmali
}

func (d *VulnDynamicLoadDetector) Detect(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	if ctx.FileType != types.FileTypeSmali || ctx.Class == nil {
		return
	}
	for i := range ctx.Class.Methods {
		detectDynamicLoadInMethod(&ctx.Class.Methods[i], ctx.Class, analysis)
	}
}

func detectDynamicLoadInMethod(m *types.SmaliMethod, class *types.SmaliClass, analysis *types.FileAnalysis) {
	if len(m.Body) == 0 {
		return
	}
	// const-string provenance: present ⇒ literal value known; absent ⇒ the
	// register was written by computation/parameter/invoke (⇒ "computed").
	strs := make(map[string]string, 8)

	emit := func(desc, evidence string, severity types.Severity, critical bool, confidence string, line int) {
		match := newMatch(types.CategoryDynamicLoad, analysis.Path, line, desc, evidence, critical)
		match.Severity = severity
		match.MethodName = m.Name
		match.ClassName = class.Name
		match.Confidence = confidence
		match.EvidenceType = "smali_ast_dataflow"
		match.Metadata = map[string]string{"finding_kind": string(finding.KindInventory), "title": "Runtime code loading API observation"}
		match.Severity = types.SeverityInfo
		match.IsCritical = false
		match.Score = 2
		match.ReasonForSeverity = "A runtime loader call is present; an untrusted source, unsafe search path or malicious payload has not been established."
		match.Explanation = &finding.Explanation{Status: "observation", Summary: desc,
			Limitations: []string{"An unresolved operand does not establish downloading, attacker control or malicious execution."},
			NextChecks:  []string{"Trace the loaded image's source, integrity checks and the behavior of recovered code."}}
		if strings.HasSuffix(evidence, " external path") {
			// A resolved shared-storage operand is stronger evidence than a
			// loader reference or an unresolved path. Keep this conditional
			// code-injection risk in the canonical findings and risk profile.
			match.Metadata = map[string]string{"finding_kind": string(finding.KindVulnerability), "title": "Code loading from shared external storage"}
			match.Severity = types.SeverityHigh
			match.IsCritical = critical
			match.ReasonForSeverity = "The loader operand resolves to shared external storage; code injection depends on file write access and integrity validation."
			match.Explanation = &finding.Explanation{Status: "needs_review", Summary: desc,
				Conditions:  []string{"An attacker can modify the loaded file and the loader does not enforce a trusted signature or integrity check."},
				Limitations: []string{"Write access depends on Android version, storage permissions and file ownership; this static call does not prove successful exploitation."},
				NextChecks:  []string{"Trace the file producer, access controls and any signature validation before the load."}}
		}
		analysis.Matches = append(analysis.Matches, match)
	}

	for bodyIdx, raw := range m.Body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if line == "" || strings.HasPrefix(line, ".") || strings.HasPrefix(line, ":") {
			continue
		}
		lineNumber := m.LineStart + bodyIdx

		if !strings.HasPrefix(line, "invoke-") {
			dest := parseDestRegister(line)
			if dest == "" {
				continue
			}
			if strings.HasPrefix(line, "const-string") {
				if reg, val, ok := parseConstStringLine(line); ok {
					strs[reg] = val
					continue
				}
			}
			if strings.HasPrefix(line, "move") {
				src := strings.Fields(strings.ReplaceAll(line, ",", ""))
				if len(src) >= 3 {
					if s, ok := strs[src[2]]; ok {
						strs[dest] = s
						continue
					}
				}
			}
			delete(strs, dest)
			continue
		}

		call, ok := parseCryptoInvoke(line)
		if !ok {
			continue
		}

		switch {
		// ── DEX class loaders ──
		case call.classDesc == "Ldalvik/system/InMemoryDexClassLoader;" && call.method == "<init>":
			// Loading DEX from memory alone is not proof of an untrusted payload:
			// legitimate packers and modular runtimes use it too. A critical result
			// requires an independently proven untrusted source → ByteBuffer flow.
			emit("InMemoryDexClassLoader used — verify that the DEX ByteBuffer comes from a "+
				"trusted, integrity-checked source",
				"InMemoryDexClassLoader.<init>", types.SeverityMedium, false, "medium", lineNumber)

		case (call.classDesc == "Ldalvik/system/DexClassLoader;" ||
			call.classDesc == "Ldalvik/system/PathClassLoader;") && call.method == "<init>":
			loader := strings.TrimSuffix(strings.TrimPrefix(call.classDesc, "Ldalvik/system/"), ";")
			if len(call.registers) < 2 {
				continue
			}
			path, literal := strs[call.registers[1]]
			switch {
			case literal && externalStoragePath(path):
				emit(loader+" loads DEX from shared external storage ("+path+
					") — a writable, unverified payload could allow code injection (CWE-829)",
					loader+".<init> external path", types.SeverityCritical, true, "high", lineNumber)
			case literal:
				// Literal app-private path: ordinary hot-patch/loader usage.
			default:
				emit(loader+" invoked with a runtime-computed DEX path — "+
					"the payload source and integrity checks require review; downloading or untrusted code is not established",
					loader+".<init> computed path", types.SeverityCritical, true, "medium", lineNumber)
			}

		// ── Absolute-path native loading ──
		case (call.classDesc == "Ljava/lang/System;" || call.classDesc == "Ljava/lang/Runtime;") &&
			call.method == "load":
			path, literal := libNameRegister(call, strs)
			if literal && externalStoragePath(path) {
				emit("System.load loads a native library from shared external storage ("+
					path+") — a writable, unverified .so could allow code injection (CWE-829)",
					"System.load external path", types.SeverityCritical, true, "high", lineNumber)
			} else if !literal {
				// ReLinker-style re-link: the operand comes from a File that the
				// same method extracted out of the app's own APK into private
				// storage. The .so origin is the signed APK, so CWE-427 (loading
				// from an unverifiable path) does not apply — this produced a
				// HIGH finding on a stock Unity/ReLinker game.
				if methodExtractsFromAppPrivateArchive(m) {
					continue
				}
				emit("System.load invoked with a runtime-computed absolute library path — "+
					"the loaded image's source and integrity checks require review",
					"System.load computed path", types.SeverityHigh, false, "medium", lineNumber)
			}

		// ── Named native loading ──
		case (call.classDesc == "Ljava/lang/System;" || call.classDesc == "Ljava/lang/Runtime;") &&
			call.method == "loadLibrary":
			if _, literal := libNameRegister(call, strs); !literal {
				emit("loadLibrary invoked with a runtime-computed library name — "+
					"the loaded library and source require review",
					"loadLibrary computed name", types.SeverityMedium, false, "medium", lineNumber)
			}
		}
	}
}

// libNameRegister returns the String operand of a System (static) or Runtime
// (instance) load/loadLibrary call and whether it resolved to a literal.
func libNameRegister(call cryptoInvoke, strs map[string]string) (string, bool) {
	argIndex := 0 // System.load/loadLibrary are static: {stringArg}
	if call.classDesc == "Ljava/lang/Runtime;" {
		argIndex = 1 // Runtime methods are virtual: {runtimeReceiver, stringArg}
	}
	if len(call.registers) <= argIndex {
		return "", false
	}
	value, ok := strs[call.registers[argIndex]]
	return value, ok
}

// methodExtractsFromAppPrivateArchive reports whether the method both reads an
// archive (the APK itself) and resolves an app-private directory. Together
// these identify the ReLinker/APK-self-extraction idiom: the loaded .so is
// copied out of the signed APK into getDir()/getFilesDir(), so its origin is
// verifiable and a "computed path" System.load is not a CWE-427 signal.
func methodExtractsFromAppPrivateArchive(m *types.SmaliMethod) bool {
	var archive, privateDir bool
	for _, raw := range m.Body {
		line := strings.ToLower(raw)
		switch {
		case strings.Contains(line, "ljava/util/zip/zipfile;") ||
			strings.Contains(line, "ljava/util/zip/zipinputstream;"):
			archive = true
		case strings.Contains(line, "->getdir(") ||
			strings.Contains(line, "->getfilesdir(") ||
			strings.Contains(line, "->getcachedir(") ||
			strings.Contains(line, "->getcodecachedir(") ||
			strings.Contains(line, "->getnobackupfilesdir(") ||
			strings.Contains(line, "->getnocachefilesdir("):
			privateDir = true
		}
		if archive && privateDir {
			return true
		}
	}
	return false
}

func externalStoragePath(path string) bool {
	clean := pathpkg.Clean(strings.ReplaceAll(path, "\\", "/"))
	for _, prefix := range dynLoadWorldWritable {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	// Removable/shared external volumes use IDs such as /storage/ABCD-1234.
	if strings.HasPrefix(clean, "/storage/") {
		return true
	}
	return false
}
