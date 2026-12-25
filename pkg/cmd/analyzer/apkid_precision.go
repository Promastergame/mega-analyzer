package main

import (
	"mega-analyzer/pkg/internal/apkid"
	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/types"
	"path/filepath"
	"strings"
)

var apkidSourceFilter = filter.NewFilter()

// APKiD raw DEX strings do not carry ownership or prove an invocation. Attribute
// a capability only to concrete methods in the entry that actually matched.
func apkidMatchIndicator(m apkid.Match, result *types.AnalysisResult) (types.Severity, string) {
	if m.ObservationReason != "" {
		return types.SeverityInfo, m.ObservationReason
	}
	if m.ID == "obfuscator.r8_optimizing" || m.Category == apkid.CategoryCompiler {
		return types.SeverityInfo, "Standard Android build-toolchain inventory"
	}
	// Unity's runtime and crash handler (Breakpad lineage) embed
	// /proc/self/status, TracerPid and PTRACE_EVENT_* strings in
	// libunity.so/libil2cpp.so. An anti-debug fingerprint matched only
	// inside the engine library is not attributed app anti-debug behavior.
	if (m.Category == apkid.CategoryAntiDebug || m.Category == apkid.CategoryAntiDisasm) && isUnityEngineLibrary(m.File) {
		return types.SeverityInfo, "Engine runtime fingerprint in Unity library (crash-handler /proc and ptrace-event strings); not attributed app anti-debug behavior"
	}
	if m.Category != apkid.CategoryManipulator && m.Category != apkid.CategoryAntiVM {
		return apkidIndicatorSeverity(m.Category), ""
	}
	if result == nil {
		return types.SeverityInfo, "Raw fingerprint has no attributed app method"
	}
	attributed := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{}}
	for path, file := range result.Files {
		if file == nil || file.SmaliClass == nil || !apkidSourceMatches(path, file, m.File) {
			continue
		}
		classPath := "smali/" + strings.TrimSuffix(strings.TrimPrefix(file.SmaliClass.Name, "L"), ";") + ".smali"
		if file.IsLibrary || file.SmaliClass.IsLibrary || apkidSourceFilter.ClassifyForPipeline(classPath).IsLibrary {
			continue
		}
		attributed.Files[path] = file
		if m.Category == apkid.CategoryManipulator {
			for _, method := range file.SmaliClass.Methods {
				for _, invoke := range method.Invokes {
					class := strings.Trim(invoke.Class, "L;")
					loader := class == "dalvik/system/DexClassLoader"
					if m.ID == "manipulator.path_class_loader" {
						loader = class == "dalvik/system/PathClassLoader" || class == "dalvik/system/InMemoryDexClassLoader"
					}
					if loader && invoke.Method == "<init>" {
						return types.SeverityMedium, "Runtime loader constructed in an app method in the matched entry"
					}
				}
			}
		}
	}
	if m.Category == apkid.CategoryAntiVM && apkidOwnedIndicatorSeverity(m.Category, attributed) == types.SeverityMedium {
		return types.SeverityMedium, "Build/emulator check attributed to an app method in the matched entry"
	}
	return types.SeverityInfo, "SDK or unattributed API fingerprint; no app-owned behavior confirmed in the matched entry"
}

func isUnityEngineLibrary(file string) bool {
	lower := strings.ToLower(strings.ReplaceAll(file, "\\", "/"))
	return strings.Contains(lower, "libunity.so") || strings.Contains(lower, "libil2cpp.so")
}

func apkidSourceMatches(path string, file *types.FileAnalysis, target string) bool {
	target = strings.ToLower(strings.ReplaceAll(target, "\\", "/"))
	if target == "" {
		return false
	}
	base := filepath.Base(target)
	for _, candidate := range []string{path, file.Path, file.RelPath} {
		candidate = strings.ToLower(strings.ReplaceAll(candidate, "\\", "/"))
		if strings.HasSuffix(candidate, target) || strings.Contains(candidate, target+"!/") || strings.Contains(candidate, target+"/") {
			return true
		}
		if strings.HasSuffix(base, ".dex") {
			smali := "smali_" + strings.TrimSuffix(base, ".dex") + "/"
			if base == "classes.dex" {
				smali = "smali/"
			}
			if strings.HasPrefix(candidate, smali) || strings.Contains(candidate, "/"+smali) {
				return true
			}
		}
	}
	return false
}

func apkidOwnedIndicatorSeverity(cat apkid.Category, result *types.AnalysisResult) types.Severity {
	if cat != apkid.CategoryAntiVM {
		return apkidIndicatorSeverity(cat)
	}
	// Raw DEX string-pool hits have no class ownership. Require the Build API
	// and a concrete emulator marker in the same app-owned method.
	for _, file := range result.Files {
		if file == nil || file.IsLibrary || !file.IsAppCode || file.SmaliClass == nil {
			continue
		}
		for _, method := range file.SmaliClass.Methods {
			build := false
			for _, line := range method.Body {
				if strings.Contains(line, "Landroid/os/Build;->") {
					build = true
					break
				}
			}
			if !build {
				continue
			}
			for _, literal := range method.StringConsts {
				value := strings.ToLower(literal.Value)
				for _, marker := range []string{"goldfish", "ranchu", "genymotion", "vbox", "sdk_gphone"} {
					if strings.Contains(value, marker) {
						return types.SeverityMedium
					}
				}
			}
		}
	}
	return types.SeverityInfo
}
