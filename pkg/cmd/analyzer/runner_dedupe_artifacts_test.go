package main

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

// A 4-ABI native library repeated the same finding once per lib/<abi>/ copy:
// JNI surface ×5, raw syscall ×3, numeric PIN ×2 on a single clean APK.
func TestDedupeArtifactFindingsMergesABICopies(t *testing.T) {
	findings := []types.ArtifactFinding{
		{Path: "/tmp/x/lib/arm64-v8a/libsand.so", Severity: types.SeverityInfo, Reason: "[jni] JNI native surface: 10 exported Java_* symbols"},
		{Path: "/tmp/x/lib/armeabi-v7a/libsand.so", Severity: types.SeverityInfo, Reason: "[jni] JNI native surface: 10 exported Java_* symbols"},
		{Path: "/tmp/x/lib/x86/libsand.so", Severity: types.SeverityInfo, Reason: "[jni] JNI native surface: 10 exported Java_* symbols"},
		{Path: "/tmp/x/lib/x86_64/libsand.so", Severity: types.SeverityInfo, Reason: "[jni] JNI native surface: 10 exported Java_* symbols"},
		{Path: "/tmp/x/lib/arm64-v8a/libsand.so", Severity: types.SeverityInfo, Reason: "[import] Raw syscall import: syscall() is imported"},
		{Path: "/tmp/x/lib/x86_64/libsand.so", Severity: types.SeverityInfo, Reason: "[import] Raw syscall import: syscall() is imported"},
		{Path: "/tmp/x/lib/arm64-v8a/libsand.so", Severity: types.SeverityInfo, Reason: "Standalone numeric literal", Payload: "********", Stages: []string{"native", "secret", "numeric-pin", "inventory"}},
		{Path: "/tmp/x/lib/x86/libsand.so", Severity: types.SeverityInfo, Reason: "Standalone numeric literal", Payload: "****", Stages: []string{"native", "secret", "numeric-pin", "inventory"}},
	}
	got := dedupeArtifactFindings(findings)
	// 1 JNI + 1 syscall + 2 numeric literals: the literals have different
	// payloads (8 vs 4 masked chars) so they stay separate — 4 findings.
	if len(got) != 4 {
		t.Fatalf("dedupeArtifactFindings() = %d findings, want 4", len(got))
	}
	// Only actually-merged findings (JNI surface, raw syscall) carry the
	// ABI-copy annotation; the two distinct numeric literals do not.
	if len(got) < 2 || !strings.Contains(got[0].Reason, "ABI copies of this library") ||
		!strings.Contains(got[1].Reason, "ABI copies of this library") {
		t.Error("merged findings are missing the ABI-copy annotation")
	}
	for _, f := range got[2:] {
		if strings.Contains(f.Reason, "ABI copies of this library") {
			t.Errorf("unmerged finding %q must not carry the ABI-copy annotation", f.Reason)
		}
	}
}

func TestDedupeArtifactFindingsKeepsDifferentFindings(t *testing.T) {
	findings := []types.ArtifactFinding{
		{Path: "/tmp/x/lib/arm64-v8a/liba.so", Severity: types.SeverityInfo, Reason: "[jni] JNI native surface: 10 exported Java_* symbols"},
		{Path: "/tmp/x/lib/arm64-v8a/libb.so", Severity: types.SeverityInfo, Reason: "[jni] JNI native surface: 10 exported Java_* symbols"},
	}
	got := dedupeArtifactFindings(findings)
	if len(got) != 2 {
		t.Fatalf("dedupeArtifactFindings() = %d findings, want 2 (different libraries must not merge)", len(got))
	}
	if len(dedupeArtifactFindings(nil)) != 0 || len(dedupeArtifactFindings(findings[:1])) != 1 {
		t.Fatal("dedupeArtifactFindings() must be a no-op for 0/1 findings")
	}
}

func TestDedupeArtifactFindingsGroupsNativeRuleWithDistinctMeasurements(t *testing.T) {
	items := []types.ArtifactFinding{
		{Path: `C:\temp\lib\arm64-v8a\transport.so`, Severity: types.SeverityInfo, Reason: "entropy 7.6", Payload: "measurement 7.6", Stages: []string{"native-id: entropy-elevated"}},
		{Path: `C:\temp\lib\x86\transport.so`, Severity: types.SeverityLow, Reason: "entropy 7.8", Payload: "measurement 7.8", Stages: []string{"native-id: entropy-elevated"}},
	}
	got := dedupeArtifactFindings(items)
	if len(got) != 1 || len(got[0].ABIs) != 2 || len(got[0].Paths) != 2 || !strings.Contains(got[0].Payload, "7.6") || !strings.Contains(got[0].Payload, "7.8") || got[0].Severity != types.SeverityLow {
		t.Fatalf("ABI measurement lost: %+v", got)
	}
	if len(got[0].Evidence) != 2 || got[0].Evidence[0].Snippet != "measurement 7.6" || got[0].Evidence[0].Location.File != items[0].Path || got[0].Evidence[1].Snippet != "measurement 7.8" || got[0].Evidence[1].Location.File != items[1].Path {
		t.Fatalf("lost measurement-to-ABI attribution: %+v", got[0].Evidence)
	}
	// Equal basenames in unrelated containers and ordinary report files stay separate.
	items[1].Path = `C:\temp\embedded.apk\lib\x86\transport.so`
	if got := dedupeArtifactFindings(items); len(got) != 2 {
		t.Fatalf("merged unrelated containers: %+v", got)
	}
	items[0].Path, items[1].Path = "one/report.json", "two/report.json"
	items[1].Reason, items[1].Payload = items[0].Reason, items[0].Payload
	if got := dedupeArtifactFindings(items); len(got) != 2 {
		t.Fatalf("merged non-native reports: %+v", got)
	}
}

func TestDedupeAPKIDArtifactsPreservesSignatureAndTarget(t *testing.T) {
	var items []types.ArtifactFinding
	for _, abi := range []string{"arm64-v8a", "armeabi-v7a"} {
		for _, id := range []string{"anti_debug.frida", "anti_debug.ptrace"} {
			items = append(items, types.ArtifactFinding{Path: "lib/" + abi + "/a.so", Reason: "APKiD " + id,
				Stages: []string{"module: apkid", "apkid-id: " + id, "target: lib/" + abi + "/a.so"}})
		}
	}
	got := dedupeArtifactFindings(items)
	if len(got) != 2 || len(got[0].ABIs) != 2 || len(got[1].ABIs) != 2 || len(got[0].Evidence) != 2 {
		t.Fatalf("APKiD merge lost native targets: %+v", got)
	}
	if twice := dedupeArtifactFindings(got); len(twice) != 2 || len(twice[0].Evidence) != 2 {
		t.Fatalf("late merge is not idempotent: %+v", twice)
	}
}
