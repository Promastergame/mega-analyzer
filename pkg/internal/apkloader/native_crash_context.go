package apkloader

import (
	"path/filepath"
	"strings"
)

// refineNativeCrashHandlerImports treats low-level facilities imported by
// known crash-handler libraries as capability inventory. A ptrace/exec import
// alone does not establish anti-debugging or malware behavior; stronger
// call-site and data-flow findings retain their original severity.
func refineNativeCrashHandlerImports(report *NativeScanReport, modulePath string) {
	if report == nil || !isKnownNativeCrashHandler(modulePath) {
		return
	}
	for i := range report.Findings {
		item := &report.Findings[i]
		if item.Assessment == "behavior" || item.Assessment == "vulnerability" {
			continue
		}
		switch item.ID {
		case "import-ptrace", "anti-debug-ptrace", "str-ptrace":
			item.Category, item.Assessment, item.Severity = "inventory", "inventory", "info"
			item.Title = "Crash-handler process-tracing reference"
			item.Description = "This known crash-reporting library references ptrace for crash handling. The import/string alone does not establish an anti-debugging gate; call sites and request arguments remain unverified."
		case "import-execve", "import-execvp":
			item.Category, item.Assessment, item.Severity = "inventory", "inventory", "info"
			item.Title = "Crash-handler process-execution import"
			item.Description = "This known crash-reporting library imports a process-execution API. Import presence alone does not establish execution by the application or malicious behavior; call sites, arguments and executed content remain unverified."
		default:
			continue
		}
		item.Evidence = item.Description
	}
}

func isKnownNativeCrashHandler(modulePath string) bool {
	name := strings.ToLower(filepath.Base(strings.ReplaceAll(modulePath, "\\", "/")))
	switch name {
	case "libcrashlytics-common.so", "libcrashlytics-ndk.so", "libcrashlytics-handler.so",
		"libcrashlytics.so", "libcrashpad.so", "libcrashpad_handler.so",
		"libapminsighta.so", "libapminsightb.so", "libxcrash.so":
		return true
	default:
		return false
	}
}
