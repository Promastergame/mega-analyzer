package niap

import (
	"strings"
	"testing"
)

func TestNIAPSkipsSDKCryptoAndDictionaryButKeepsConcreteBypass(t *testing.T) {
	dir := reviewTarget(t, map[string]string{
		"smali_classes5/org/bouncycastle/Provider.smali": `const-string v0, "AES/ECB/PKCS5Padding"
const-string v1, "HmacMD5"`,
		"smali_classes5/org/brotli/dec/Dictionary.smali": `const-string v0, "http://dictionary.noise.invalid"`,
		"smali/com/unity3d/ads/Network.smali": `.class public Lcom/unity3d/ads/Network;
.method public run()V
const-string v0, "ALLOW_ALL_HOSTNAME_VERIFIER"
return-void
.end method`,
	})
	report, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"FCS_COP.1.1(1)-aes-ecb", "FCS_COP.1.1(4)-hmac-md5", "FTP_DIT_EXT.1.1-cleartext-http"} {
		if match := findMatch(t, report, id); match.Matched {
			t.Errorf("SDK primitive/dictionary became vulnerability: %+v", match)
		}
	}
	match := findMatch(t, report, "FTP_DIT_EXT.1.1-tls-bypass")
	if match.Status != StatusFailed || len(match.Locations) != 1 {
		t.Fatalf("concrete bypass lost: %+v", match)
	}
	loc := match.Locations[0]
	if loc.Line != 3 || loc.Class != "Lcom/unity3d/ads/Network;" || loc.Method != "run()V" || !loc.IsLibrary {
		t.Fatalf("missing source context: %+v", loc)
	}
	manifest := findMatch(t, report, "FDP_DEC_EXT.1.1")
	if manifest.Status != StatusManual || strings.Contains(manifest.Message, "is declared") {
		t.Fatalf("missing manifest contradiction: %+v", manifest)
	}
}
func TestNIAPSmaliPlaintextPreferenceHasCoordinates(t *testing.T) {
	dir := reviewTarget(t, map[string]string{"smali/app/Prefs.smali": `.class public Lapp/Prefs;
.method public save()V
.locals 3
const-string v1, "session_token"
invoke-interface {v0, v1, v2}, Landroid/content/SharedPreferences$Editor;->putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;
return-void
.end method`})
	report, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	match := findMatch(t, report, "FCS_STO_EXT.1.1-plaintext-secrets")
	if match.Status != StatusFailed || len(match.Locations) != 1 || match.Locations[0].Line != 5 || match.Locations[0].Method != "save()V" {
		t.Fatalf("missing preference write: %+v", match)
	}
}

func TestNIAPSmaliPreferenceDoesNotReuseOverwrittenKey(t *testing.T) {
	dir := reviewTarget(t, map[string]string{"smali/app/Prefs.smali": `.class public Lapp/Prefs;
.method public save()V
.locals 3
const-string v1, "session_token"
const/4 v1, 0x0
invoke-interface {v0, v1, v2}, Landroid/content/SharedPreferences$Editor;->putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;
return-void
.end method`})
	report, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if match := findMatch(t, report, "FCS_STO_EXT.1.1-plaintext-secrets"); match.Matched {
		t.Fatalf("stale key register became plaintext-secret write: %+v", match)
	}
}
