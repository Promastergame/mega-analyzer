package sastrules

import (
	"strings"
	"testing"
)

func TestHiddenAPIBypassReferencesAreObservations(t *testing.T) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{
		`invoke-static {v0}, Lorg/lsposed/hiddenapibypass/HiddenApiBypass;->setHiddenApiExemptions([Ljava/lang/String;)Z`,
		`const-string v0, "dalvik/system/VMRuntime"`,
	} {
		report := newReport("fixture")
		report.Matches = engine.scanFile("classes.dex!/smali/com/mrlee/lifeok$j.smali", []byte(code))
		finalize(report)
		found := false
		for _, m := range report.Observations {
			if m.RuleID == "dex_hidden_api_bypass" {
				found = true
				if m.Severity != SevInfo {
					t.Fatalf("hidden API reference scored as %s", m.Severity)
				}
			}
		}
		if !found || len(report.Matches) != 0 || report.Score != 0 {
			t.Fatalf("expected only hidden API inventory; report=%+v", report)
		}
	}
}

func TestSignatureKillerHooksRequireCorrelatedHookEvidence(t *testing.T) {
	rule := embeddedRule(t, "dex_signature_killer_hooks")
	engine := NewEngineFromRuleSets([]RuleSet{{Name: "fixture", Rules: []Rule{rule}}})
	code := `.class public Lcom/mrlee/lifeok;
.super Landroid/app/Application;
.method private static killPM()V
    invoke-static {v0, v1, v2}, Ljava/lang/reflect/Proxy;->newProxyInstance(Ljava/lang/ClassLoader;[Ljava/lang/Class;Ljava/lang/reflect/InvocationHandler;)Ljava/lang/Object;
    invoke-interface {v0, v1}, Landroid/os/Parcelable$Creator;->createFromParcel(Landroid/os/Parcel;)Ljava/lang/Object;
    return-void
.end method
.method private static native killOpen()V
.end method`
	if got := engine.scanFile("classes.dex!/smali/com/mrlee/lifeok.smali", []byte(code)); len(got) != 1 || got[0].RuleID != rule.ID {
		t.Fatalf("signature-killer hook evidence not recognized: %+v", got)
	}
	for _, marker := range []string{"killPM", "killOpen", "newProxyInstance", "createFromParcel"} {
		incomplete := strings.ReplaceAll(code, marker, "unrelated")
		if got := engine.scanFile("smali/app/Ordinary.smali", []byte(incomplete)); len(got) != 0 {
			t.Fatalf("missing %s must not identify Signature Killer: %+v", marker, got)
		}
	}
}

func TestSignatureKillerCreatorReplacementWithoutProxy(t *testing.T) {
	rule := embeddedRule(t, "dex_signature_killer_creator")
	engine := NewEngineFromRuleSets([]RuleSet{{Name: "fixture", Rules: []Rule{rule}}})
	// ApkSignatureKillerEx keeps createFromParcel in its Parcelable.Creator
	// inner class. The outer class installs that creator instead of a Proxy.
	code := `.class public Lcom/mrlee/lifeok;
.super Landroid/app/Application;
.method private static killPM(Ljava/lang/String;Ljava/lang/String;)V
    new-instance v1, Landroid/content/pm/Signature;
    invoke-direct {v1, v4}, Landroid/content/pm/Signature;-><init>([B)V
    sget-object v4, Landroid/content/pm/PackageInfo;->CREATOR:Landroid/os/Parcelable$Creator;
    const-string v4, "CREATOR"
    invoke-virtual {v3, v4, v2}, Ljava/lang/reflect/Field;->set(Ljava/lang/Object;Ljava/lang/Object;)V
    const-string v1, "sPackageInfoCache"
    return-void
.end method
.method private static killOpen(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V
    return-void
.end method`
	if got := engine.scanFile("classes.dex!/smali/com/mrlee/lifeok.smali", []byte(code)); len(got) != 1 || got[0].RuleID != rule.ID {
		t.Fatalf("PackageInfo creator signature replacement not recognized: %+v", got)
	}
	for _, marker := range []string{"killPM", "killOpen", "PackageInfo;->CREATOR", "Signature;-><init>", "Field;->set", "sPackageInfoCache"} {
		incomplete := strings.ReplaceAll(code, marker, "unrelated")
		if got := engine.scanFile("smali/app/Ordinary.smali", []byte(incomplete)); len(got) != 0 {
			t.Fatalf("missing %s must not identify creator replacement: %+v", marker, got)
		}
	}
}
