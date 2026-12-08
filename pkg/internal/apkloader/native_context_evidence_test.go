package apkloader

import (
	"strings"
	"testing"
)

func TestNativeContextEvidencePreservesUncertainStartAndRaw(t *testing.T) {
	ref := NativeContextReference{Kind: "key_exchange_reference", Section: ".rodata", Value: "raw concatenation x25519", Offset: 0x100,
		Previews: []NativeContextPreview{{Value: "x25519", Offset: 0x112}}}
	got := NativeContextEvidence([]NativeContextReference{ref}, "assets/recovered.elf")
	if len(got) != 1 || got[0].Snippet != ref.Value || !strings.Contains(got[0].Preview, "x25519") || !strings.Contains(got[0].Description, "starting string boundary unknown") {
		t.Fatalf("preview erased forensic boundary or raw data: %+v", got)
	}
}
