package sastrules

import "testing"

func TestIMADynamicLoaderPrimitivesAreNotAppHighFindings(t *testing.T) {
	rule := embeddedRule(t, "dex_dynamic_code_load")
	e := NewEngineFromRuleSets([]RuleSet{{Name: "fixture", Rules: []Rule{rule}}})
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

func TestPathClassLoaderSubclassDeclarationIsNotDynamicLoaderFinding(t *testing.T) {
	rule := embeddedRule(t, "dex_dynamic_code_load")
	e := NewEngineFromRuleSets([]RuleSet{{Name: "fixture", Rules: []Rule{rule}}})
	data := []byte(`.class public LRJ0;
.super Ldalvik/system/PathClassLoader;
.method public loadClass(Ljava/lang/String;)Ljava/lang/Class;
    invoke-virtual {p0, p1}, Ldalvik/system/PathClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    return-object v0
.end method`)
	if got := e.scanFile("classes3.dex!/smali/RJ0.smali", data); len(got) != 0 {
		t.Fatalf("PathClassLoader subclass/delegation alone must not be HIGH: %+v", got)
	}
	data = []byte("invoke-direct {v0}, Ldalvik/system/PathClassLoader;-><init>(Ljava/lang/String;Ljava/lang/ClassLoader;)V")
	if got := e.scanFile("smali/app/Loader.smali", data); len(got) != 1 || got[0].Severity != SevHigh {
		t.Fatalf("actual PathClassLoader construction should remain detectable: %+v", got)
	}
}

func embeddedRule(t *testing.T, id string) Rule {
	t.Helper()
	ruleSets, err := LoadEmbeddedRuleSets()
	if err != nil {
		t.Fatal(err)
	}
	for _, ruleset := range ruleSets {
		for _, rule := range ruleset.Rules {
			if rule.ID == id {
				return rule
			}
		}
	}
	t.Fatalf("embedded rule %q not found", id)
	return Rule{}
}
