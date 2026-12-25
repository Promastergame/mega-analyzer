package sastrules

import "testing"

// A dotted quad that names an SDK version (Amazon IAP SDK_VERSION =
// "2.0.76.4") is not an IP disclosure, in a field declaration or in a
// version getter. A bare quad without version context still is.
func TestIPDisclosureIgnoresSDKVersionQuads(t *testing.T) {
	rule := embeddedRule(t, "android_ip_disclosure")
	e := NewEngineFromRuleSets([]RuleSet{{Name: "fixture", Rules: []Rule{rule}}})
	path := "smali/app/PurchasingService.smali"
	for name, data := range map[string]string{
		"field":  `.field public static final SDK_VERSION:Ljava/lang/String; = "2.0.76.4"`,
		"getter": ".method public static getSDKVersion()Ljava/lang/String;\n    const-string v0, \"2.0.76.4\"\n    return-object v0\n.end method",
		"java":   `public static final String SDK_VERSION = "2.0.76.4";`,
	} {
		if got := e.scanFile(path, []byte(data)); len(got) != 0 {
			t.Errorf("%s: SDK version quad reported as IP disclosure: %+v", name, got)
		}
	}
	plain := ".method public foo()V\n    const-string v0, \"203.0.113.99\"\n    return-void\n.end method"
	if got := e.scanFile(path, []byte(plain)); len(got) != 1 {
		t.Fatalf("bare quad without version context must still report: %+v", got)
	}

	// Amazon IAP signed-payload copy: no version words nearby at all,
	// but the owning package is a known billing SDK (library path).
	signedPayload := ".method private static c()V\n    const/16 v2, 9\n    new-array v2, v2, [Ljava/lang/Object;\n    const/4 v4, 0\n    const-string v5, \"2.0.76.4\"\n    aput-object v5, v2, v4\n.end method"
	if got := e.scanFile(path, []byte(signedPayload)); len(got) != 1 {
		t.Fatalf("control: app-owned signed-payload quad must report once: %+v", got)
	}
	if got := e.scanFile("smali/com/amazon/device/iap/internal/util/a.smali", []byte(signedPayload)); len(got) != 0 {
		t.Fatalf("Amazon IAP library quad must be suppressed by SDK context: %+v", got)
	}
}
