package report

import (
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestFriendlyFileName(t *testing.T) {
	index := map[string]string{
		"recovered_code/abc123.so": "assets/pTRqQtzfQcD (AES-decrypted, key from rbfzisce)!/base.apk!/lib/arm64-v8a/libkeepalive_engine.so",
	}

	if got := friendlyFileName(index, "recovered_code/abc123.so"); got != "libkeepalive_engine.so [inner: base.apk]" {
		t.Errorf("recovered hash key: got %q", got)
	}
	if got := friendlyFileName(index, "assets/X!/base.apk!/AndroidManifest.xml"); got != "AndroidManifest.xml [inner: base.apk]" {
		t.Errorf("inner manifest: got %q", got)
	}
	if got := friendlyFileName(index, "AndroidManifest.xml"); got != "AndroidManifest.xml" {
		t.Errorf("top-level manifest must stay untagged: got %q", got)
	}
	if got := friendlyFileName(index, "recovered_code/unknown.so"); got != "unknown.so" {
		t.Errorf("unregistered hash key falls back to basename: got %q", got)
	}
	if got := friendlyFileName(index, "smali/x1/b.smali"); got != "x1/b.smali" {
		t.Errorf("smali name must carry its package: got %q", got)
	}
	if got := friendlyFileName(index, "smali_classes2/com/amiroid/a2048/MainActivity.smali"); got != "com/amiroid/a2048/MainActivity.smali" {
		t.Errorf("smali_classes2 name must carry its package: got %q", got)
	}
}

func TestRecoveredSourcePaths(t *testing.T) {
	artifacts := []types.RecoveredArtifact{
		{Kind: "elf", SHA256: "abc", Metadata: map[string]string{"source_path": "assets/payload.apk!/base.apk!/lib/arm64-v8a/libx.so"}},
		{Kind: "dex", SHA256: "def", Metadata: map[string]string{"source_path": "assets/payload.apk!/base.apk!/classes.dex"}},
		{Kind: "elf", SHA256: "no-source"},
	}
	index := recoveredSourcePaths(artifacts)
	if index["recovered_code/abc.so"] != "assets/payload.apk!/base.apk!/lib/arm64-v8a/libx.so" {
		t.Errorf("elf kind must map to recovered_code/<sha>.so key: %v", index)
	}
	if index["recovered_code/def.dex"] != "assets/payload.apk!/base.apk!/classes.dex" {
		t.Errorf("dex kind must map to recovered_code/<sha>.dex key: %v", index)
	}
	if _, ok := index["recovered_code/no-source.so"]; ok {
		t.Error("artifacts without source_path must be skipped")
	}
}
