package crackpoint

import "testing"

func TestCodecSignatureChecksAreNotTamperGates(t *testing.T) {
	syms := []SymbolRef{{Name: "VP8CheckSignature", Kind: SymbolExport}, {Name: "VP8LCheckSignature", Kind: SymbolExport}, {Name: "isProjected", Kind: SymbolMethod}}
	if got := NewFinder().FindCrackPointsInSymbols(syms, "renamed.so", PlatformNative); got.TotalFound != 0 {
		t.Fatalf("codec/UI symbols produced gates: %+v", got.CrackPoints)
	}
	syms = []SymbolRef{{Name: "checkSignature", Kind: SymbolExport}, {Name: "isPro", Kind: SymbolMethod}}
	if got := NewFinder().FindCrackPointsInSymbols(syms, "renamed.so", PlatformNative); got.TotalFound != 2 {
		t.Fatalf("real protection gates were lost: %+v", got.CrackPoints)
	}
}

// Substring accidents inside ordinary identifiers must not become tamper
// gates: Friday (frida), Exposed* (xposed), PTRACE_EVENT_* (ptrace) - all
// observed in stock libunity.so strings. CamelCase probes (detectFrida,
// isXposedDetected) and standalone tokens still fire.
func TestSubstringAccidentsAreNotTamperGates(t *testing.T) {
	noise := []SymbolRef{
		{Name: "Friday", Kind: SymbolString},
		{Name: "VFXExposedProperty", Kind: SymbolString},
		{Name: "ExposedReference", Kind: SymbolString},
		{Name: "exposedParameterNames", Kind: SymbolString},
		{Name: "PTRACE_EVENT_FORK", Kind: SymbolString},
		{Name: "UnityEngine.ExposedPropertyResolver::ResolveReferenceBindingsInternal_Injected", Kind: SymbolString},
	}
	if got := NewFinder().FindCrackPointsInSymbols(noise, "libunity.so", PlatformNative); got.TotalFound != 0 {
		t.Fatalf("substring accidents produced tamper gates: %+v", got.CrackPoints)
	}
	real := []SymbolRef{
		{Name: "detectFrida", Kind: SymbolMethod},
		{Name: "isXposedDetected", Kind: SymbolMethod},
		{Name: "frida-agent", Kind: SymbolString},
		{Name: "ptrace", Kind: SymbolExport},
	}
	if got := NewFinder().FindCrackPointsInSymbols(real, "libapp.so", PlatformNative); got.TotalFound != 4 {
		t.Fatalf("real frida/xposed/ptrace gates were lost: %+v", got.CrackPoints)
	}
}
