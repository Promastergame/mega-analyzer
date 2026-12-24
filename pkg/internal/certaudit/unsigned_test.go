package certaudit

import "testing"

func TestUnsignedAndUnparseableSignersNeverGradeSecure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		entries    map[string][]byte
		wantStatus string
	}{
		{"unsigned", map[string][]byte{"AndroidManifest.xml": []byte(`<manifest package="outer"/>`)}, "unsigned"},
		{"manifest without signer", map[string][]byte{"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\n")}, "unsigned"},
		{"broken signature", map[string][]byte{"META-INF/CERT.RSA": []byte("broken")}, "unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := AnalyzeAPK(writeTestAPK(t, tc.entries))
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Certs) != 0 || rep.Verdict == "secure" || rep.Score < 20 || rep.SignatureStatus != tc.wantStatus {
				t.Fatalf("0 cert audit incorrectly secure: %+v", rep)
			}
		})
	}
}
