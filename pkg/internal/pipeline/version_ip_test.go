package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func versionQuadLoc(t *testing.T, content, quad string) (int, int) {
	t.Helper()
	start := strings.Index(content, quad)
	if start < 0 {
		t.Fatalf("quad %q not in fixture", quad)
	}
	return start, start + len(quad)
}

func TestIsBuildVersionIPReferenceSmali(t *testing.T) {
	field := `.field public static final SDK_VERSION:Ljava/lang/String; = "2.0.76.4"`
	if s, e := versionQuadLoc(t, field, "2.0.76.4"); !isBuildVersionIPReference([]byte(field), s, e) {
		t.Error("smali SDK_VERSION field not recognized")
	}

	getter := ".method public static getSDKVersion()Ljava/lang/String;\n    const-string v0, \"2.0.76.4\"\n    return-object v0\n.end method"
	if s, e := versionQuadLoc(t, getter, "2.0.76.4"); !isBuildVersionIPReference([]byte(getter), s, e) {
		t.Error("const-string in getSDKVersion not recognized")
	}

	plain := ".method public foo()V\n    const-string v0, \"203.0.113.99\"\n    return-void\n.end method"
	if s, e := versionQuadLoc(t, plain, "203.0.113.99"); isBuildVersionIPReference([]byte(plain), s, e) {
		t.Error("bare quad in ordinary method misclassified as version")
	}

	// Log sentence naming the version inside the same literal.
	logLine := `.method public <init>()V
    const-string v2, "In-App Purchasing SDK initializing. SDK Version 2.0.76.4, IS_SANDBOX_MODE: "
.end method`
	if s, e := versionQuadLoc(t, logLine, "2.0.76.4"); !isBuildVersionIPReference([]byte(logLine), s, e) {
		t.Error("quad after 'SDK Version' in same literal not recognized")
	}

	// JSON metadata: previous line is the "sdkVersion" key.
	keyed := ".method public a()V\n    const-string v6, \"sdkVersion\"\n    const-string v8, \"2.0.76.4\"\n    invoke-virtual {v0, v6, v8}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;\n.end method"
	if s, e := versionQuadLoc(t, keyed, "2.0.76.4"); !isBuildVersionIPReference([]byte(keyed), s, e) {
		t.Error("quad after sdkVersion key line not recognized")
	}

	// A method that just read SDK_VERSION and then emits the same
	// literal as metadata (Amazon IAP internal helpers).
	through := ".method public a()Ljava/lang/String;\n    sget-object v0, Lcom/amazon/device/iap/PurchasingService;->SDK_VERSION:Ljava/lang/String;\n    const-string v1, \"2.0.76.4\"\n    return-object v1\n.end method"
	if s, e := versionQuadLoc(t, through, "2.0.76.4"); !isBuildVersionIPReference([]byte(through), s, e) {
		t.Error("const-string after SDK_VERSION read not recognized")
	}
}

// A context-free bare quad in library (SDK) code is inventory noise
// (signed-payload version copies), while the same quad in app code is
// retained as an address reference.
func TestIPv4LibraryBareQuadSuppressed(t *testing.T) {
	content := ".method private static c()V\n    const-string v5, \"2.0.76.4\"\n    return-void\n.end method"
	for _, isLibrary := range []bool{false, true} {
		ctx, fa := qualityContext("smali/com/amazon/device/iap/internal/util/a.smali", content, types.FileTypeSmali)
		fa.IsLibrary = isLibrary
		NewThreatIndicatorsDetector().detectIPv4(ctx, NewFileSignals(ctx.Path), fa)
		if isLibrary && len(fa.Matches) != 0 {
			t.Fatalf("library bare quad must be suppressed: %+v", fa.Matches)
		}
		if !isLibrary && len(fa.Matches) != 1 {
			t.Fatalf("app bare quad must be retained: %+v", fa.Matches)
		}
	}
}
