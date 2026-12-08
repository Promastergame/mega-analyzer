package filter

import "testing"

func TestCanonicalSmaliPathRemovesNestedOriginBeforeSDKAttribution(t *testing.T) {
	f := NewFilter()
	for _, origin := range []string{
		"classes5.dex!/smali/org/bouncycastle/Provider.smali",
		"assets/packed.apk!/classes5.dex!/smali_classes5/org/bouncycastle/Provider.smali",
		`assets\packed.apk!\classes5.dex!\smali\org\bouncycastle\Provider.smali`,
		"assets/payload.bin (staged-stream-recovered)#code/org/bouncycastle/Provider.smali",
		"assets/packed.apk!/payload.bin#code/org/bouncycastle/Provider.smali",
	} {
		if got := CanonicalSmaliPath(origin); got != "smali/org/bouncycastle/Provider.smali" {
			t.Errorf("CanonicalSmaliPath(%q) = %q", origin, got)
		}
		if f.IsAppCode(origin) {
			t.Errorf("provenance hid the SDK namespace: %s", origin)
		}
	}
	if got := EmbeddedClassificationPath("__relocated__/a-long-path.dex"); got != "__relocated__/a-long-path.dex" {
		t.Fatalf("physical relocation path was rewritten: %s", got)
	}
}
