package sastrules

import (
	"strings"
	"testing"
)

func TestSignatureLookupIsObservationButProxyReplacementRemainsThreat(t *testing.T) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, code string
		threat     bool
	}{
		{"classes55.dex!/smali/com/google/android/gms/common/GoogleSignatureVerifier.smali", "getPackageInfo(\n GET_SIGNATURES signatures", false},
		{"smali/com/app/Verifier.smali", "getPackageInfo(\n GET_SIGNATURES signatures", false},
		{"classes55.dex!/smali/com/google/android/gms/common/GoogleSignatureVerifier.smali", "getPackageInfo(\n GET_SIGNATURES signatures\n Proxy.newProxyInstance( IPackageManager sPackageManager", true},
	} {
		r := newReport("test")
		r.Matches = engine.scanFile(tc.path, []byte(tc.code))
		finalize(r)
		found, observed := false, false
		for _, m := range r.Matches {
			found = found || m.RuleID == "dex_signature_spoof_proxy"
		}
		for _, m := range r.Observations {
			observed = observed || m.RuleID == "dex_signature_spoof_proxy"
		}
		if found != tc.threat || observed == tc.threat {
			t.Fatalf("%s threat=%v observed=%v want threat=%v", tc.path, found, observed, tc.threat)
		}
		if !tc.threat && !strings.Contains(RenderMarkdown(r), "no PackageManager replacement") {
			t.Fatal("observation explanation missing")
		}
	}
}

func TestPasswordDebugLabelCannotConsumeFollowingSmaliLines(t *testing.T) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		code string
		want bool
	}{
		{"const-string v0, \"password: \"\ninvoke-virtual {p0, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;\nconst-string v1, \"enabled\"", false},
		{"password = \"r3al-production-secret\"", true},
	} {
		matches := engine.scanFile("classes6.dex!/smali/androidx/core/view/accessibility/AccessibilityNodeInfoCompat.smali", []byte(tc.code))
		found := false
		for _, m := range matches {
			found = found || m.RuleID == "secret_generic_password_assignment"
		}
		if found != tc.want {
			t.Fatalf("password finding=%v want %v: %+v", found, tc.want, matches)
		}
	}
}
