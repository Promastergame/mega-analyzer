package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/peinspect"
	"mega-analyzer/pkg/internal/types"
)

func binaryOnlyResult() *types.AnalysisResult {
	result := types.NewAnalysisResult("sample.exe")
	nx := false
	result.MachineCodeReports = []types.MachineCodeReport{{
		Target: "sample.exe", Format: "pe", Arch: "x86_64", Verdict: "high", Score: 89,
		Hardening: types.MachineCodeHardening{NX: &nx, WxSections: 3},
	}}
	result.Run = &types.RunMetadata{Status: "complete"}
	return result
}

func TestBinaryTargetTitleAndHardeningRows(t *testing.T) {
	result := binaryOnlyResult()
	md := NewMarkdownReporter(result).BuildMarkdown()
	if !strings.Contains(md, "# 🔥 BINARY ANALYSIS REPORT") {
		t.Fatal("standalone PE report must not be titled APK ANALYSIS REPORT")
	}
	view := NewViewBuilder(result, DefaultOptions()).Build()
	if len(view.MachineCodeReports) != 1 {
		t.Fatalf("machine code views: %+v", view.MachineCodeReports)
	}
	labels := map[string]bool{}
	for _, row := range view.MachineCodeReports[0].HardeningRows {
		labels[row.Mitigation] = true
	}
	for _, want := range []string{"DEP / NX", "ASLR (DYNAMICBASE)", "CFG (Guard CF)", "Authenticode"} {
		if !labels[want] {
			t.Errorf("PE hardening rows missing %q: %v", want, labels)
		}
	}
	for _, unwanted := range []string{"RELRO", "FORTIFY_SOURCE"} {
		if labels[unwanted] {
			t.Errorf("PE hardening rows must not show ELF-only %q", unwanted)
		}
	}
}

// Regression: a default MSVC binary carries validated load-config CFG
// instrumentation but not the GUARD_CF bit — the hardening table must
// agree with the "CFG disabled" finding, an absent signature must read
// "unsigned" (not invalid), and the sidebar brand must not say APK.
func TestBinaryTargetCFGRowAndUnsignedLabelAndLogo(t *testing.T) {
	result := binaryOnlyResult()
	result.MachineCodeReports[0].PE = &peinspect.Metadata{
		DllCharacteristics: 0x8160, // NX+DYNAMICBASE, no GUARD_CF
		LoadConfigPresent:  true,
		CFValid:            true, // load config instrumented, bit unset
		CFGStatus:          "not_configured",
		Signature:          peinspect.Signature{Status: "absent", Kind: "none", Integrity: "unknown"},
	}
	view := NewViewBuilder(result, DefaultOptions()).Build()
	rows := map[string]string{}
	for _, row := range view.MachineCodeReports[0].HardeningRows {
		rows[row.Mitigation] = row.Status
	}
	if rows["CFG (Guard CF)"] == "enabled" {
		t.Fatalf("CFG row claims enabled without GUARD_CF bit: %v", rows)
	}
	if rows["Authenticode"] != "unsigned" {
		t.Fatalf("absent signature must render unsigned, got %q", rows["Authenticode"])
	}
	if got := view.MachineCodeReports[0].PE.Signature; !strings.HasPrefix(got, "unsigned / integrity unknown") {
		t.Fatalf("signature view=%q, want unsigned prefix", got)
	}

	html := NewHTMLReporter(result).BuildHTML()
	if !strings.Contains(html, `logo-text">Binary analysis<`) {
		t.Fatal("sidebar logo must say Binary analysis for a PE target")
	}
	if strings.Contains(html, `logo-text">APK analysis<`) {
		t.Fatal("sidebar logo still brands a PE report as APK analysis")
	}
}

func TestDotNetUsesPEMitigationsWhenLoadConfigIsMissing(t *testing.T) {
	r := binaryOnlyResult()
	r.MachineCodeReports[0].Format = "pe-dotnet"
	r.MachineCodeReports[0].PE = &peinspect.Metadata{Signature: peinspect.Signature{Status: "absent"}}
	v := NewViewBuilder(r, DefaultOptions()).Build()
	rows := map[string]string{}
	for _, row := range v.MachineCodeReports[0].HardeningRows {
		rows[row.Mitigation] = row.Status
	}
	if rows["CFG (Guard CF)"] != "missing" || rows["Authenticode"] != "unsigned" || rows["RELRO"] != "" {
		t.Fatalf("incorrect PE hardening rows: %v", rows)
	}
}

func TestCapabilityLabelsIncludePackerEvasion(t *testing.T) {
	out := capabilityLabels("native.packer-rwx-section artifact")
	found := false
	for _, label := range out[4] {
		if label == "Evasion / concealment" {
			found = true
		}
	}
	if !found {
		t.Fatalf("packer findings must fill the Evasion capability column: %v", out)
	}
}
