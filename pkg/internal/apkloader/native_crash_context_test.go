package apkloader

import "testing"

func TestKnownCrashHandlerImportsBecomeInventory(t *testing.T) {
	for _, module := range []string{"libcrashlytics-common.so", "libapminsighta.so", "libapminsightb.so", "libxcrash.so"} {
		report := &NativeScanReport{Findings: []NativeFinding{
			mkFinding("import-ptrace", "anti-analysis", "medium", "ptrace", "ptrace import"),
			mkFinding("import-execve", "import", "high", "execve", "execve import"),
			mkFinding("verified-self-attach", "behavior", "high", "observed ptrace", "verified PTRACE_TRACEME call"),
			mkFinding("network-fd-execution-imports", "capability", "high", "network-fed execution", "co-imports"),
		}}
		refineNativeCrashHandlerImports(report, "lib/arm64-v8a/"+module)
		for _, item := range report.Findings {
			switch item.ID {
			case "import-ptrace", "import-execve":
				if item.Severity != "info" || item.Assessment != "inventory" || item.Category != "inventory" {
					t.Errorf("%s: expected import-only observation, got %+v", module, item)
				}
			case "verified-self-attach", "network-fd-execution-imports":
				if item.Severity != "high" {
					t.Errorf("%s: stronger independent finding was suppressed: %+v", module, item)
				}
			}
		}
	}
}

func TestCrashHandlerImportRefinementRequiresKnownModule(t *testing.T) {
	for _, module := range []string{"libapp.so", "libcrashlytics-common-custom.so"} {
		report := &NativeScanReport{Findings: []NativeFinding{
			mkFinding("import-ptrace", "anti-analysis", "medium", "ptrace", "ptrace import"),
			mkFinding("import-execve", "import", "high", "execve", "execve import"),
		}}
		refineNativeCrashHandlerImports(report, module)
		if report.Findings[0].Severity != "medium" || report.Findings[1].Severity != "high" {
			t.Fatalf("unrecognized module inherited crash-handler context: %s: %+v", module, report.Findings)
		}
	}
}
