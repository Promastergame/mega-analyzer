package apkloader

import (
	"debug/elf"
	"strings"
)

const (
	sentryBreadcrumbExport = "Java_io_sentry_android_ndk_NativeScope_nativeAddBreadcrumb"
	sentryModuleListExport = "Java_io_sentry_android_ndk_NativeModuleListLoader_nativeLoadModuleList"
)

// Defined public JNI functions or a coherent C API identify the Sentry NDK
// implementation even when its shared object has been renamed. A consumer's
// undefined symbols, hidden/local functions and raw strings cannot grant this
// context to another library.
func nativeSentryNDKExports(symbols []elf.Symbol) bool {
	return nativeSentryNDKIdentity(symbols) != ""
}

func nativeSentryNDKIdentity(symbols []elf.Symbol) string {
	defined := make(map[string]bool, len(symbols))
	for _, symbol := range symbols {
		binding := elf.ST_BIND(symbol.Info)
		visibility := elf.ST_VISIBILITY(symbol.Other)
		if symbol.Section == elf.SHN_UNDEF || elf.ST_TYPE(symbol.Info) != elf.STT_FUNC ||
			(binding != elf.STB_GLOBAL && binding != elf.STB_WEAK) ||
			(visibility != elf.STV_DEFAULT && visibility != elf.STV_PROTECTED) {
			continue
		}
		defined[symbol.Name] = true
	}
	if defined[sentryBreadcrumbExport] && defined[sentryModuleListExport] {
		return sentryBreadcrumbExport + ", " + sentryModuleListExport
	}
	// Some builds rename the Sentry C API namespace as well as the file.
	// Require its coherent crash-reporting API, including a Crashpad option,
	// under one common prefix rather than trusting a single SDK-like name.
	const crashpadOption = "_options_set_crashpad_wait_for_upload"
	for _, symbol := range symbols {
		prefix, matches := strings.CutSuffix(symbol.Name, crashpadOption)
		if !matches || prefix == "" || !defined[symbol.Name] {
			continue
		}
		var evidence []string
		for _, suffix := range []string{"_add_breadcrumb", "_capture_minidump", "_options_set_dsn", crashpadOption, "_capture_event", "_sdk_version"} {
			name := prefix + suffix
			if !defined[name] {
				evidence = nil
				break
			}
			evidence = append(evidence, name)
		}
		if len(evidence) > 0 {
			return strings.Join(evidence, ", ")
		}
	}
	return ""
}

func refineSentryNDKTracing(report *NativeScanReport, symbols []elf.Symbol) {
	identity := nativeSentryNDKIdentity(symbols)
	if identity == "" {
		return
	}
	for i := range report.Findings {
		item := &report.Findings[i]
		switch item.ID {
		case "import-ptrace", "anti-debug-ptrace":
			item.Title = "Sentry NDK process-tracing import"
		case "str-ptrace":
			item.Title = "Sentry NDK process-tracing reference"
		default:
			continue
		}
		item.Category, item.Assessment, item.Severity = "inventory", "inventory", "info"
		item.Description = "Defined Sentry NDK exports identify a crash-reporting library. ptrace is used by crash handlers for process inspection; its presence here alone does not establish anti-debugging or application unpacking. The request arguments and call sites remain unverified."
		item.Evidence = "ptrace import/reference; defined Sentry exports: " + identity
	}
}
