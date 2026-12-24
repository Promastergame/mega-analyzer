package crackpoint

import "testing"

func TestMNNDequantizationTextIsNotRootProtection(t *testing.T) {
	symbols := []SymbolRef{{Name: "Alloc dequant mWeightKernelSum", Kind: SymbolString, Raw: "Alloc dequant mWeightKernelSum"}}
	result := NewFinder().FindCrackPointsInSymbols(symbols, "libMNN.so", PlatformNative)
	if len(result.CrackPoints) != 0 {
		t.Fatalf("ordinary MNN diagnostic string became a protection finding: %+v", result.CrackPoints)
	}
}

func TestKernelSUMarkerRemainsDetectable(t *testing.T) {
	for _, value := range []string{"KernelSU", "kernelsu", "com.kernelsu.manager"} {
		symbols := []SymbolRef{{Name: value, Kind: SymbolString, Raw: value}}
		result := NewFinder().FindCrackPointsInSymbols(symbols, "libapp.so", PlatformNative)
		if len(result.CrackPoints) == 0 || result.CrackPoints[0].Category != "root" {
			t.Errorf("root framework marker %q was missed: %+v", value, result.CrackPoints)
		}
	}
}
