package apkid

import "testing"

func TestZIPDecoyDEXDoesNotSupplyCompilerEvidence(t *testing.T) {
	apk := writeFakeAPK(t, map[string][]byte{
		"classes.dex":   []byte("dex\n035\x00 real unmarked DEX"),
		"//classes.dex": []byte("dex\n035\x00 emitter: com.android.tools.r8 v3.3.75"),
	})
	rep, err := Scan(apk)
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range rep.Matches {
		if match.ID == "compiler.d8_r8" {
			t.Fatalf("compiler evidence came from a parser decoy: %+v", match)
		}
	}
}
