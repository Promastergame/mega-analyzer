package sastrules

import "testing"

// A PathClassLoader subclass constructor (DynamiteModule delegate
// shape) with computed paths is an observation, not a HIGH dynamic
// DEX load. An external-storage literal keeps the HIGH.
func TestDynloadSubclassConstructorIsObservationNotHigh(t *testing.T) {
	rule := embeddedRule(t, "dex_dynamic_code_load")
	e := NewEngineFromRuleSets([]RuleSet{{Name: "fixture", Rules: []Rule{rule}}})

	subclass := ".class public LRJ0;\n.super Ldalvik/system/PathClassLoader;\n" +
		".method public constructor <init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V\n" +
		"    invoke-direct {p0, p1, p2, p3, p4}, Ldalvik/system/PathClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V\n" +
		"    return-void\n.end method\n"
	got := e.scanFile("classes3.dex!/smali/RJ0.smali", []byte(subclass))
	for _, m := range got {
		if m.Severity == SevHigh || m.Severity == SevCritical {
			t.Fatalf("delegate classloader subclass kept %s severity: %+v", m.Severity, m)
		}
	}
	if entries := SummarizeFindings(&Report{Matches: got}); len(entries) != 0 {
		t.Fatalf("observation match must not become a sidecar finding: %+v", entries)
	}

	// Real RJ0 shape (AI_Retouch classes3.dex): a PathClassLoader subclass
	// whose IR has NO <init> call at all - only an overridden loadClass.
	// The bare ".super Ldalvik/system/PathClassLoader;" reference on line 2
	// must not match dex_dynamic_code_load (the pre-fix patterns were bare
	// "PathClassLoader" and fired exactly there, holding Malware at HIGH).
	realRJ0 := ".class public final LRJ0;\n.super Ldalvik/system/PathClassLoader;\n\n" +
		".method public final loadClass(Ljava/lang/String;Z)Ljava/lang/Class;\n" +
		"    invoke-super {v1, v2, v3}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;Z)Ljava/lang/Class;\n" +
		"    return-object v2\n.end method\n"
	if got := e.scanFile("classes3.dex!/smali/RJ0.smali", []byte(realRJ0)); len(got) != 0 {
		t.Fatalf("bare .super PathClassLoader reference (no <init>/new/loadDex) must not match: %+v", got)
	}

	external := ".method public load()V\n" +
		"    const-string v0, \"/sdcard/payload.dex\"\n" +
		"    invoke-direct {v0}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;)V\n" +
		"    return-void\n.end method\n"
	got = e.scanFile("smali/app/Loader.smali", []byte(external))
	if len(got) != 1 || got[0].Severity != SevHigh {
		t.Fatalf("external-storage DexClassLoader must stay HIGH: %+v", got)
	}
}
