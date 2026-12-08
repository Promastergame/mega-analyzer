package sastrules

import "testing"

func TestIMADynamicLoaderPrimitivesAreNotAppHighFindings(t *testing.T) {
	e := NewEngineFromRuleSets([]RuleSet{{Name: "fixture", Rules: []Rule{{ID: "dex_dynamic_code_load", Title: "Dynamic DEX/class loading", Severity: "high", PatternType: PatRegex, Pattern: "DexClassLoader"}}}})
	data := []byte("invoke-direct {v0}, Ldalvik/system/DexClassLoader;-><init>()V")
	for _, path := range []string{
		"com/google/ads/interactivemedia/v3/internal/zzoo.smali",
		"smali_classes4/com/google/ads/interactivemedia/v3/internal/zziv.smali",
		"app.apk!/com/google/ads/interactivemedia/v3/internal/zzki.smali",
	} {
		if got := e.scanFile(path, data); len(got) != 0 {
			t.Errorf("SDK primitive reported as app loader: %s: %+v", path, got)
		}
	}
	if got := e.scanFile("smali/app/Loader.smali", data); len(got) != 1 || got[0].Severity != SevHigh {
		t.Fatalf("app-owned dynamic loader lost: %+v", got)
	}
}
