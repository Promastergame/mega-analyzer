package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/types"
)

const minifiedGMSProtectionContext = "minified_gms_protection_context"

// Google AARs can preserve the Maven coordinate as DEX source-file metadata
// even when R8 renames the descriptor. An ordinary invoke or string literal
// mentioning AdMob is not ownership evidence.
func gmsSourceArtifact(source string) string {
	coordinate, ok := strings.CutPrefix(source, "com.google.android.gms:")
	if !ok {
		return ""
	}
	artifact, version, ok := strings.Cut(coordinate, "@@")
	if !ok || len(version) == 0 || len(version) > 32 || strings.Count(version, ".") < 2 {
		return ""
	}
	for _, part := range strings.Split(version, ".") {
		if part == "" || strings.Trim(part, "0123456789") != "" {
			return ""
		}
	}
	switch artifact {
	case "play-services-ads", "play-services-ads-lite", "play-services-ads-base",
		"play-services-basement", "play-services-base", "play-services-tasks":
		return artifact
	}
	return ""
}

func gmsType(name string) bool {
	return strings.HasPrefix(serviceClassDescriptor(name), "com/google/android/gms/")
}

// Even a genuine dependency does not make its caller a library. If this root
// contains GMS-linked classes, do not apply the old package-wide heuristics;
// the per-class check below is used only for scheduling and attribution.
func sharedGMSPackage(files []*types.FileAnalysis) bool {
	for _, file := range files {
		class := file.SmaliClass
		if gmsSourceArtifact(class.Source) != "" || gmsType(class.SuperClass) {
			return true
		}
		for _, iface := range class.Interfaces {
			if gmsType(iface) {
				return true
			}
		}
		for _, method := range class.Methods {
			for _, call := range method.Invokes {
				if gmsType(call.Class) {
					return true
				}
			}
		}
	}
	return false
}

func minifiedGMSArtifact(file *types.FileAnalysis, appPackage string, priorities map[string]int) string {
	if file == nil || file.SmaliClass == nil {
		return ""
	}
	class := file.SmaliClass
	artifact := gmsSourceArtifact(class.Source)
	if artifact == "" {
		return ""
	}
	name := serviceClassDescriptor(class.Name)
	if name == "" || appPackage != "" && strings.HasPrefix(name, strings.ReplaceAll(appPackage, ".", "/")+"/") {
		return ""
	}
	if _, appReachable := priorities["L"+name+";"]; appReachable {
		return ""
	}
	super := serviceClassDescriptor(class.SuperClass)
	switch super {
	case "android/app/Application", "android/app/Activity", "android/app/Service", "android/content/BroadcastReceiver", "android/content/ContentProvider":
		return ""
	}
	simple := classSimpleName(name)
	googleShort := strings.HasPrefix(simple, "zz") && len(simple) <= 7 && strings.Trim(simple, "abcdefghijklmnopqrstuvwxyz0123456789") == ""
	if !googleShort && !looksObfuscatedClassName(simple) {
		return ""
	}
	for _, match := range file.Matches {
		if match.IsCritical || match.Severity >= types.SeverityHigh || match.Category == types.CategoryMalware ||
			match.Category.Group() == types.GroupCodeLoading || match.Metadata["finding_kind"] == "malware" || match.Metadata["finding_kind"] == "vulnerability" {
			return ""
		}
	}
	linked := gmsType(name) || gmsType(super)
	for _, iface := range class.Interfaces {
		linked = linked || gmsType(iface)
	}
	for _, method := range class.Methods {
		if method.Access.IsNative() || method.Name == "attachBaseContext" || method.Name == "onReceive" || method.Name == "onStartCommand" {
			return ""
		}
		for _, call := range method.Invokes {
			owner := serviceClassDescriptor(call.Class)
			if runtimeSensitiveGMSContext(owner, call.Method) {
				return ""
			}
			linked = linked || gmsType(owner)
		}
	}
	if linked {
		return artifact
	}
	return ""
}

func runtimeSensitiveGMSContext(owner, method string) bool {
	if strings.HasPrefix(owner, "dalvik/system/") {
		return true
	}
	switch owner {
	case "java/lang/Runtime", "java/lang/System":
		return method == "exec" || method == "load" || method == "loadLibrary"
	case "java/lang/ProcessBuilder":
		return method == "start"
	case "java/lang/ClassLoader":
		return method == "loadClass" || method == "defineClass"
	}
	return false
}

// Only legacy tokens without behavioral evidence qualify. Direct debugger
// calls, branch/rule findings, runtime loaders and all other matches are left
// untouched, even on a class with SDK provenance.
func weakGMSProtectionMatch(match types.Match) bool {
	if match.IsCritical || match.Severity >= types.SeverityHigh || match.EvidenceType != "" || len(match.Evidence) != 0 ||
		match.Metadata["rule_id"] != "" || match.Metadata["finding_kind"] != "" {
		return false
	}
	switch match.Category {
	case types.CategoryDebugDetection:
		return match.Pattern == "isDebuggable" || match.Pattern == "isDebugBuild"
	case types.CategoryEmulatorDetection:
		return match.Pattern == `"goldfish"` || match.Pattern == `"ranchu"` || match.Pattern == "Build.FINGERPRINT"
	}
	return false
}
