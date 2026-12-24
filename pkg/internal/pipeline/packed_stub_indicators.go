package pipeline

import (
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// packedStubIndicators reports two blind spots that surface together on
// single-class stub loaders (observed: com.pwtia.dxjtz — a 1-class
// Application stub whose attachBaseContext loads the real app from an
// encrypted asset):
//
//  1. Machine-generated identifiers. The packer renames the stub class and
//     the manifest package to random mixed-case tokens; nothing in the report
//     named that, so the random package/class read like a normal app.
//  2. A protection-classifier/static-evidence mismatch. The GNN model ran
//     (status complete) and found zero protection indicators while the static
//     engines recorded dynamic DEX loading and an encrypted-asset payload —
//     the model saw too few methods (the stub) to produce any signal, and the
//     report must say so instead of implying "no protection evidence".
func packedStubIndicators(result *types.AnalysisResult) []finding.Finding {
	var out []finding.Finding
	if item := machineGeneratedIdentifierFinding(result); item != nil {
		out = append(out, *item)
	}
	if item := gnnStaticMismatchFinding(result); item != nil {
		out = append(out, *item)
	}
	if item := permissionBloatingFinding(result); item != nil {
		out = append(out, *item)
	}
	if item := nonASCIIIdentifierFinding(result); item != nil {
		out = append(out, *item)
	}
	return out
}

// permissionBloatingFinding flags manifest permission stuffing: dozens of
// app-private permissions with machine-generated names (observed: 482
// declared permissions, ~100 of them random-suffixed
// "com.pwtia.dxjtz.USAGE_SERVICE_XSYVSG"-style entries). Legitimate apps
// declare a handful; bulk-generated permissions pad the manifest to evade
// signature-based and ML triage while contributing nothing to function.
func permissionBloatingFinding(result *types.AnalysisResult) *finding.Finding {
	if result == nil {
		return nil
	}
	// The declared-permission inventory comes from the parsed manifest
	// matches: FileAnalysis.XMLData is released after manifest processing, so
	// both the outer manifest and embedded-container manifests (!/…) are
	// counted through their MANIFEST_PERMISSION matches.
	var permissions []string
	for path, fa := range result.Files {
		if fa == nil {
			continue
		}
		slash := filepath.ToSlash(strings.ToLower(path))
		if !strings.HasSuffix(slash, "androidmanifest.xml") {
			continue
		}
		for _, m := range fa.Matches {
			if m.Category == types.CategoryManifestPermission && m.Pattern != "" {
				permissions = append(permissions, m.Pattern)
			}
		}
	}
	if len(permissions) < 40 {
		return nil
	}
	appPrefix := ""
	if result.AppPackage != "" {
		appPrefix = result.AppPackage + "."
	}
	custom := 0
	randomSuffixed := 0
	for _, perm := range permissions {
		if strings.HasPrefix(perm, "android.permission.") || strings.HasPrefix(perm, "com.android.") {
			continue
		}
		custom++
		base := strings.TrimPrefix(perm, appPrefix)
		// Generated suffixes: an uppercase underscore segment appended to a
		// readable name (USAGE_SERVICE_XSYVSG), or a segment that is itself
		// random uppercase noise.
		for _, segment := range strings.Split(base, "_") {
			if len(segment) >= 6 && segment == strings.ToUpper(segment) && looksRandomSuffix(segment) {
				randomSuffixed++
				break
			}
		}
	}
	if custom < 30 {
		return nil
	}
	description := fmt.Sprintf(
		"The manifest declares %d permissions, %d of them app-private (%d with generated uppercase suffixes). Bulk-generated permission names pad the manifest against signature-based and ML triage; no legitimate product needs this many declared permissions.",
		len(permissions), custom, randomSuffixed)
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: "android.manifest.permission_bloating", Detector: "manifest_reconcile", Kind: finding.KindMalware,
		Category: string(types.CategoryMalware), Title: "Manifest permission bloating (anti-triage padding)",
		Description: description, Severity: "medium", Confidence: 0.85,
		EvidenceType: "manifest_permissions", Evidence: fmt.Sprintf("declared=%d custom=%d generated=%d", len(permissions), custom, randomSuffixed),
		Location: finding.Location{File: "AndroidManifest.xml"},
	})
	item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
		Limitations: []string{"A high custom-permission count alone does not prove evasion intent; enterprise suites also declare many app-private permissions."}}
	return &item
}

// looksRandomSuffix scores an uppercase segment as generated noise: high
// per-character entropy and mixed letter/digit content without any vowel
// structure (XSYVSG vs SERVICE).
func looksRandomSuffix(segment string) bool {
	letters, digits := 0, 0
	var counts [256]int
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		counts[c]++
		switch {
		case c >= 'A' && c <= 'Z':
			letters++
		case c >= '0' && c <= '9':
			digits++
		default:
			return false
		}
	}
	if digits == 0 && letters < len(segment) {
		return false
	}
	vowels := counts['A'] + counts['E'] + counts['I'] + counts['O'] + counts['U']
	if vowels > len(segment)/3 {
		return false // readable words keep vowel structure
	}
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(len(segment))
		entropy -= p * math.Log2(p)
	}
	return entropy >= 2.5
}

// isRecoveredContainerPath reports whether a finding location points inside
// an offline-recovered container (the staged-asset stream image, the AES
// matryoshka or an embedded-code artifact) rather than the analyzed target
// itself.
func isRecoveredContainerPath(path string) bool {
	slash := filepath.ToSlash(strings.ToLower(path))
	return strings.Contains(slash, "(staged-stream-recovered)") ||
		strings.Contains(slash, "(offline-recovered)") ||
		strings.Contains(slash, "#code/") ||
		strings.Contains(slash, "recovered_code/") ||
		strings.Contains(slash, "!/")
}

// machineGeneratedIdentifierFinding flags app classes whose simple name looks
// like generated random data: long, mixed case, contains digits and measures
// high per-character entropy. Compiler-generated names (access$, $r8$…) and
// short ProGuard renames (a, b, c1) stay below the gates.
func machineGeneratedIdentifierFinding(result *types.AnalysisResult) *finding.Finding {
	if result == nil || len(result.Files) == 0 {
		return nil
	}
	type witness struct {
		class  string
		sha256 string
	}
	var hits []witness
	classifier := filter.NewFilter()
	for path, fa := range result.Files {
		if fa == nil || fa.SmaliClass == nil || fa.IsLibrary || fa.SmaliClass.IsLibrary {
			continue
		}
		// Skip classes recovered from embedded containers: their obfuscated
		// names are already covered by the packing findings; the identity
		// signal this detector reports is the analyzed target's own classes.
		slash := filepath.ToSlash(path)
		if strings.Contains(slash, "(staged-stream-recovered)") ||
			strings.Contains(slash, "#code/") ||
			strings.Contains(slash, "recovered_code/") {
			continue
		}
		// SimpleName is the parser's own short form; Name may arrive dotted
		// ("com.lolqxhjj....Px2cBIQvdBgZJAHLwf3iANaXjC") or as an L-form
		// descriptor, so normalize both before taking the last segment.
		name := fa.SmaliClass.SimpleName
		if name == "" {
			name = smaliSimpleClass(strings.ReplaceAll(fa.SmaliClass.Name, ".", "/"))
		}
		// Third-party namespaces routinely contain long mixed-case protocol and
		// certificate type names (for example BouncyCastle's GF2n/X509 classes).
		// They are library inventory, not evidence that the app's own code was
		// renamed by a packer. Keep this signal scoped to app-owned namespaces.
		classPath := strings.ToLower(strings.ReplaceAll(fa.SmaliClass.Name, ".", "/"))
		if knownLibraryClassPath(classPath) {
			continue
		}
		if !isMachineGeneratedIdentifier(name) {
			continue
		}
		if classifier.ClassifyForPipeline(path).IsLibrary ||
			classifier.ClassifyForPipeline("smali/"+strings.TrimSuffix(strings.TrimPrefix(classPath, "l"), ";")+".smali").IsLibrary {
			continue
		}
		w := witness{class: name}
		if h := fa.Hash; len(h) > 12 {
			w.sha256 = h[:12]
		}
		hits = append(hits, w)
	}
	if len(hits) == 0 {
		return nil
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].class < hits[j].class })
	const maxListed = 5
	listed := make([]string, 0, maxListed)
	for i, h := range hits {
		if i >= maxListed {
			break
		}
		listed = append(listed, h.class)
	}
	description := fmt.Sprintf(
		"%d app class name(s) look machine-generated (%s): long random mixed-case tokens with digits. Randomized identifiers are produced by hardening protectors or dropper builders — the class names, the package id and the resource paths cannot be tied to a human-readable product.",
		len(hits), strings.Join(listed, ", "))
	if len(hits) > maxListed {
		description += fmt.Sprintf(" And %d more.", len(hits)-maxListed)
	}
	if result.AppPackage != "" {
		description += " Manifest package: " + result.AppPackage + "."
	}
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: "android.obfuscation.machine_generated_identifiers", Detector: "identifier_entropy", Kind: finding.KindInventory,
		Category: string(types.CategoryObfuscatedString), Title: "Machine-generated code identifiers",
		Description: description, Severity: "info", Confidence: 0.8,
		EvidenceType: "class_identifier", Evidence: description,
		Location: finding.Location{File: "AndroidManifest.xml"},
	})
	item.Explanation = &finding.Explanation{Status: "observation", Summary: description,
		Limitations: []string{"Identifier entropy alone does not prove malicious intent; obfuscated but legitimate apps share this trait."}}
	return &item
}

func knownLibraryClassPath(path string) bool {
	path = strings.TrimPrefix(path, "l")
	for _, prefix := range []string{
		"org/bouncycastle/", "org/brotli/", "androidx/", "com/google/", "com/unity3d/",
		"com/apple/", "com/facebook/", "com/squareup/", "okhttp3/", "kotlin/", "kotlinx/",
		"javax/", "java/", "sun/", "org/apache/", "org/json/",
	} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// Require high character entropy and disordered mixed case. Long descriptive
// CamelCase identifiers with a numeric protocol term are not random tokens.
func isMachineGeneratedIdentifier(name string) bool {
	if len(name) < 20 {
		return false
	}
	var counts [256]int
	digits, upper, lower, upperPairs := 0, 0, 0, 0
	previousUpper := false
	lowerRun, readableRuns := 0, 0
	for _, r := range name {
		c := byte(r)
		counts[c]++
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'A' && c <= 'Z':
			upper++
			if previousUpper {
				upperPairs++
			}
		case c >= 'a' && c <= 'z':
			lower++
			lowerRun++
			if lowerRun == 3 {
				readableRuns++
			}
		default:
			return false // separators/underscores: not a generated token
		}
		if c < 'a' || c > 'z' {
			lowerRun = 0
		}
		previousUpper = c >= 'A' && c <= 'Z'
	}
	// Readable CamelCase protocol names have high character entropy too.
	// Require mixed-case disorder, not merely a numeric term such as X509,
	// Http2 or I18n embedded in a long descriptive name.
	if digits == 0 || lower == 0 || upper < 4 || upper*3 < upper+lower || upperPairs < 2 || readableRuns >= 2 {
		return false
	}
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(len(name))
		entropy -= p * math.Log2(p)
	}
	return entropy >= 3.0
}

// nonASCIIIdentifierFinding flags a dominant share of app classes whose names
// carry non-ASCII characters (Arabic/Urdu/RTL glyphs, Cyrillic, CJK). DEX
// identifiers legally accept any Unicode, so obfuscators hide package and
// class structure behind native-script glyphs that signature tools, grep
// pipelines and most ML tokenizers cannot handle (observed: the stage-3 RAT
// DEX named its classes إۊ۲ڽِٓر/ت, آۋۻؾ۹/ت, ڟەطڽٲ/ء while the Latin
// random-name detector only caught Px2cBIQvdBgZJAHLwf3iANaXjC). Bankers and
// protector-packed apps share this trait; a >10% share across app code is a
// strong obfuscation signal.
func nonASCIIIdentifierFinding(result *types.AnalysisResult) *finding.Finding {
	if result == nil || len(result.Files) == 0 {
		return nil
	}
	total, nonASCII := 0, 0
	var samples []string
	for _, fa := range result.Files {
		if fa == nil || fa.SmaliClass == nil || !fa.IsAppCode {
			continue
		}
		name := fa.SmaliClass.SimpleName
		if name == "" {
			name = smaliSimpleClass(strings.ReplaceAll(fa.SmaliClass.Name, ".", "/"))
		}
		if name == "" {
			continue
		}
		total++
		if hasNonASCIIRune(name) {
			nonASCII++
			if len(samples) < 5 {
				samples = append(samples, name)
			}
		}
	}
	// Gates: at least 5 classes and >10% share — a single oddly-named class or
	// a lone localized helper must not fire the finding.
	if total == 0 || nonASCII < 5 || nonASCII*10 <= total {
		return nil
	}
	description := fmt.Sprintf(
		"%d of %d app-code classes (%.0f%%) carry non-ASCII identifiers (%s…). DEX names legally accept any Unicode, so obfuscators hide package and class structure behind native-script glyphs that signature tools and grep pipelines cannot handle — a trait shared by protectors and banking trojans.",
		nonASCII, total, 100*float64(nonASCII)/float64(total), strings.Join(samples, ", "))
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: "android.obfuscation.non_ascii_identifiers", Detector: "identifier_entropy", Kind: finding.KindInventory,
		Category: string(types.CategoryObfuscatedString), Title: "Non-ASCII (native-script) class identifiers",
		Description: description, Severity: "info", Confidence: 0.8,
		EvidenceType: "class_identifier", Evidence: fmt.Sprintf("non_ascii=%d total=%d samples=%s", nonASCII, total, strings.Join(samples, ", ")),
		Location: finding.Location{File: "classes.dex"},
	})
	item.Explanation = &finding.Explanation{Status: "observation", Summary: description,
		Limitations: []string{"Localized apps may legitimately use native-script class names; the ratio, not the script itself, is the signal."}}
	return &item
}

// hasNonASCIIRune reports whether the identifier contains a rune above ASCII.
func hasNonASCIIRune(name string) bool {
	for _, r := range name {
		if r > 0x7F {
			return true
		}
	}
	return false
}

// gnnStaticMismatchFinding reports a protection classifier that completed
// with zero accepted indicators while the static engines independently
// recorded packing evidence (dynamic DEX loading or a high-entropy asset
// payload). Predictions that stayed below the quality gate are expected on a
// packed stub — the honest framing is "no accepted verdict", not "no
// protection".
func gnnStaticMismatchFinding(result *types.AnalysisResult) *finding.Finding {
	if result == nil || result.GNNDiagnostics == nil {
		return nil
	}
	d := result.GNNDiagnostics
	if d.Status != "complete" || d.AcceptedFindings > 0 || d.UncorroboratedPredictions > 0 {
		return nil
	}
	if d.MethodsProcessed == 0 {
		return nil
	}
	dynamicLoad := false
	for _, fa := range result.Files {
		if fa == nil || !fa.IsAppCode {
			continue
		}
		for _, m := range fa.Matches {
			if m.Category == types.CategoryDynamicLoad {
				dynamicLoad = true
				break
			}
		}
		if dynamicLoad {
			break
		}
	}
	// CodeRecovery stays nil on scans where the embedded-recovery stage
	// never created a summary (e.g. profiles that skip asset recovery);
	// the coverage counter is the fallback packed-asset signal.
	packedAsset := result.Coverage.SkippedAPKResources > 0
	if result.CodeRecovery != nil && len(result.CodeRecovery.HighEntropyAssets) > 0 {
		packedAsset = true
	}
	if !dynamicLoad && !packedAsset {
		return nil
	}
	var signals []string
	if dynamicLoad {
		signals = append(signals, "dynamic DEX/class loading in app code")
	}
	if packedAsset {
		signals = append(signals, "opaque high-entropy assets")
	}
	detail := fmt.Sprintf(
		"The protection classifier completed with zero accepted protection indicators after processing %d method(s), while static evidence shows %s.",
		d.MethodsProcessed, strings.Join(signals, " and "))
	if d.UncertainPredictions > 0 {
		detail += fmt.Sprintf(" %d prediction(s) stayed below the model's quality gate and were not counted — no protection verdict was reached, which is the expected outcome on packed code where the informative classes live in the dropped payload.", d.UncertainPredictions)
	}
	detail += " Rely on the static packing findings for the triage verdict."
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: "gnn.static_loader_fallback", Detector: "gnn_coverage", Kind: finding.KindHardening,
		Category: "protection_coverage", Title: "Protection classifier reached no verdict on a packed app",
		Description: detail, Severity: "low", Confidence: 0.9,
		EvidenceType: "gnn_diagnostics", Evidence: fmt.Sprintf("status=%s methods_processed=%d accepted=%d uncertain=%d", d.Status, d.MethodsProcessed, d.AcceptedFindings, d.UncertainPredictions),
		Location: finding.Location{File: "classes.dex"},
	})
	item.Explanation = &finding.Explanation{Status: "observation", Summary: detail,
		Limitations: []string{"The classifier is a licensing/protection taxonomy model; the absence of indicators is not a benign verdict."}}
	return &item
}
