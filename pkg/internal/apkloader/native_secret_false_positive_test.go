package apkloader

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
)

// Digit runs inside high-entropy (encrypted/packed) regions are chance
// ASCII, not PIN literals - hundreds fire on packed game binaries.
func TestNumericPinFindingsSkipEncryptedRegions(t *testing.T) {
	blob := make([]byte, 4096)
	for i := range blob {
		z := uint64(i) + 0x9E3779B97F4A7C15
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		blob[i] = byte((z ^ (z >> 31)) >> 56)
	}
	copy(blob[2048:2052], "1234")
	blob[2047], blob[2052] = 0, 0
	for _, f := range NativeSecretFindings(blob, "libpacked.so", true, true) {
		if f.PayloadFull == "1234" && strings.Contains(f.Reason, "numeric") {
			t.Fatalf("digit run inside encrypted region reported as PIN: %+v", f)
		}
	}

	calm := make([]byte, 4096)
	copy(calm[2048:2052], "1234")
	found := false
	for _, f := range NativeSecretFindings(calm, "libcalm.so", true, true) {
		if f.PayloadFull == "1234" {
			found = true
		}
	}
	if !found {
		t.Fatal("calm isolated digit run must still be probed")
	}
}

func TestNativeSecretFindingsIgnoresJNINamesAndPublicKeys(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(der)
	const jniName = "a/bd/jniutils/TokenUtils"

	var data bytes.Buffer
	data.WriteString("noise\x00")
	data.WriteString(jniName + "\x00")
	data.WriteString(publicKey + "\x00")

	for _, finding := range NativeSecretFindings(data.Bytes(), "libtk.so", true, false) {
		if finding.PayloadFull == jniName || finding.PayloadFull == publicKey {
			t.Errorf("non-secret native string was reported as a credential: %+v", finding)
		}
	}
}

// Engine-runtime identifier strings containing the word "token" were
// reported HIGH as embedded credentials in libunity.so/libil2cpp.so.
func TestNativeSecretFindingsIgnoresEngineTokenIdentifiers(t *testing.T) {
	metadata := []string{
		"il2cpp_class_get_type_token",
		"il2cpp_method_get_token",
		"kVK_GGP_frame_token",
		"EXTRA_REMOTE_INTENT_TOKEN",
		"./Src/EnlightenAPI/LibSrc/GeoCore/GeoTokenList.cpp",
		"publickeytoken",
	}
	var data bytes.Buffer
	data.WriteString("noise\x00")
	for _, s := range metadata {
		data.WriteString(s + "\x00")
	}
	data.WriteString("AKIA1B2C3D4E5F6G7H8J\x00")
	sawAWS := false
	for _, finding := range NativeSecretFindings(data.Bytes(), "libunity.so", true, false) {
		for _, s := range metadata {
			if finding.PayloadFull == s {
				t.Errorf("engine metadata identifier reported as credential %q: %+v", s, finding)
			}
		}
		if finding.PayloadFull == "AKIA1B2C3D4E5F6G7H8J" {
			sawAWS = true
		}
	}
	if !sawAWS {
		t.Fatal("provider-family credential must survive the metadata gate")
	}
}
