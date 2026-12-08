package apkloader

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNativeELFAssetsReachFullArtifactScan(t *testing.T) {
	const shield = "assets/shield/apk.shield-v1.pro.so"
	const sdk = "assets/libKwProtectSDK.so"
	data := nativeELFFixture(nil, []byte("/system/bin/sh\x00"))
	input := filepath.Join(t.TempDir(), "input.apk")
	if err := os.WriteFile(input, securityZIP(t, map[string]string{
		"AndroidManifest.xml": `<manifest package="example.nativeassets"><application/></manifest>`,
		shield:                string(data), sdk: string(data),
	}), 0600); err != nil {
		t.Fatal(err)
	}
	extractor := NewExtractor()
	extractor.TempDir = t.TempDir()
	root, err := extractor.PrepareInput(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{shield, sdk} {
		target := filepath.Join(root, filepath.FromSlash(member))
		if !slices.Contains(extractor.NativeSoPaths, target) {
			t.Fatalf("native asset not scheduled for native analysis: %s", member)
		}
		hasHardening, hasString := false, false
		for _, artifact := range extractor.Findings {
			if artifact.Path != target {
				continue
			}
			hasHardening = hasHardening || strings.HasPrefix(artifact.Reason, "ELF hardening (arm64)")
			hasString = hasString || slices.Contains(artifact.Stages, "native-id: str-/system/bin/sh")
		}
		if !hasHardening || !hasString {
			t.Fatalf("asset ELF did not receive structural and string analysis: %s; hardening=%t, native string=%t", member, hasHardening, hasString)
		}
	}
}
