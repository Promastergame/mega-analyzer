package pipeline

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func nativeCryptoSearchContent(ctx *FileDetectContext, analysis *types.FileAnalysis) []byte {
	lower := ctx.ContentLower
	var masked []byte
	mask := func(start, end int) {
		if masked == nil {
			masked = bytes.Clone(lower)
		}
		clear(masked[start:end])
	}
	// A JNI symbol names the implementing class, not an installed wallet.
	for start := 0; start < len(lower); {
		at := bytes.Index(lower[start:], []byte("java_"))
		if at < 0 {
			break
		}
		at += start
		end := at
		for end < len(lower) && lower[end] >= 33 && lower[end] <= 126 {
			end++
		}
		if (at == 0 || lower[at-1] < 33 || lower[at-1] > 126) && apkloader.NativeJNIClass("Java_"+string(lower[at+5:end])) != "" {
			mask(at, end)
		}
		start = end
	}
	// ELF brand strings already have full section context. Other crypto
	// references, including PE/Mach-O and sectionless ELF content, still run.
	for _, match := range analysis.Matches {
		if match.Metadata["rule_id"] != "native.brand_reference" {
			continue
		}
		for _, evidence := range match.Evidence {
			value := []byte(strings.ToLower(evidence.Snippet))
			if len(value) == 0 {
				continue
			}
			for start := 0; start < len(lower); {
				at := bytes.Index(lower[start:], value)
				if at < 0 {
					break
				}
				at += start
				end := at + len(value)
				if (at == 0 || lower[at-1] == 0) && (end == len(lower) || lower[end] == 0) {
					mask(at, end)
				}
				start = end
			}
		}
	}
	if masked != nil {
		return masked
	}
	return lower
}

// Targeted context stays outside the generic crypto category: an own JNI class
// called MetaMask, or a masking hostname, is not evidence of wallet targeting.
func inspectNativeContext(content []byte, analysis *types.FileAnalysis) {
	refs, limited := apkloader.NativeContextReferences(content)
	groups := make(map[string][]apkloader.NativeContextReference)
	for _, ref := range refs {
		groups[ref.Kind] = append(groups[ref.Kind], ref)
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, kind := range keys {
		title := "Native contextual references: " + strings.ReplaceAll(kind, "_", " ")
		m := newMatch(types.CategoryNative, analysis.Path, 0, title, title, false)
		m.Severity, m.Score, m.Confidence, m.EvidenceType = types.SeverityInfo, 0, "high", "native_context_string"
		m.Metadata = map[string]string{"rule_id": "native." + kind, "title": title, "finding_kind": "inventory", "native_context": "true"}
		m.Evidence = apkloader.NativeContextEvidence(groups[kind], analysis.Path)
		var jniClasses []string
		for _, ref := range groups[kind] {
			if len(ref.Context) <= 2048 { // complete evidence above survives this optional surrounding view
				m.Context = ref.Context
			}
			if ref.JNIClass != "" && !slices.Contains(jniClasses, ref.JNIClass) {
				jniClasses = append(jniClasses, ref.JNIClass)
			}
		}
		if len(jniClasses) > 0 {
			m.Metadata["native_exported_jni_classes"] = strings.Join(jniClasses, "\n")
		}
		m.Explanation = &finding.Explanation{Status: "observation", Summary: title,
			Limitations: []string{"These strings provide build, protocol or attribution context. Adjacent Rust literals use bounded previews. Their presence does not establish execution, data collection, C2, repackaging or wallet targeting."},
			NextChecks:  []string{"Inspect references to these strings and verify the native callers and any destination before assigning behavior."}}
		analysis.Matches = append(analysis.Matches, m)
	}
	if limited {
		m := newMatch(types.CategoryNative, analysis.Path, 0, "Native context extraction coverage limit", "Native context extraction coverage limit", false)
		m.Severity, m.Score = types.SeverityInfo, 0
		m.Metadata = map[string]string{"rule_id": "native.context_coverage_limited", "finding_kind": "inventory"}
		m.Explanation = &finding.Explanation{Status: "observation", Summary: "Targeted ELF string extraction reached a byte, string or output limit. Oversized strings and malformed ranges are omitted; retained evidence contains complete strings."}
		analysis.Matches = append(analysis.Matches, m)
	}
}

func nativeJNIPackageMismatchFindings(result *types.AnalysisResult) []finding.Finding {
	if result == nil || result.AppPackage == "" {
		return nil
	}
	var out []finding.Finding
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil {
			continue
		}
		seen := make(map[string]bool)
		for _, match := range file.Matches {
			for _, class := range strings.Split(match.Metadata["native_exported_jni_classes"], "\n") {
				if class == "" || seen[class] || strings.HasPrefix(class, result.AppPackage+".") {
					continue
				}
				seen[class] = true
				title := "JNI export namespace differs from the application package"
				desc := fmt.Sprintf("Defined JNI exports reference %s, while the manifest package is %s. Prebuilt libraries routinely use their own Java namespaces; this difference alone does not establish repackaging.", class, result.AppPackage)
				if strings.HasPrefix(class, "com.example.") {
					title = "JNI export retains a template project namespace"
					desc += " The com.example namespace is a useful template/build attribution artifact. Compare the DEX native declarations to distinguish a renamed template from an ordinary bundled library."
				}
				item := finding.FromLegacy(finding.LegacyInput{RuleID: "native.jni_package_mismatch", Kind: finding.KindInventory,
					Category: string(types.CategoryNative), Title: title, Description: desc, Severity: "info", Confidence: .95,
					EvidenceType: "native_jni_export", Evidence: "manifest package=" + result.AppPackage + "; defined JNI class=" + class,
					Location: finding.Location{File: path}})
				for _, evidence := range match.Evidence {
					if apkloader.NativeJNIClass(evidence.Snippet) == class {
						item.Evidence = append(item.Evidence, evidence)
					}
				}
				item.Explanation = &finding.Explanation{Status: "observation", Summary: desc,
					Limitations: []string{"Third-party JNI libraries commonly have namespaces different from the APK package. This attribution observation adds no risk score."}}
				out = append(out, item)
			}
		}
	}
	return out
}
