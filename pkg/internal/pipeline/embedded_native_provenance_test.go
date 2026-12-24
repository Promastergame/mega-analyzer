package pipeline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestEmbeddedNativeQueuePreservesAPKMemberAndSavedArtifact(t *testing.T) {
	root := t.TempDir()
	assetDir := filepath.Join(root, "assets")
	if err := os.Mkdir(assetDir, 0700); err != nil {
		t.Fatal(err)
	}
	spake, control := embeddedTestELF(), embeddedTestELF()
	control[128] ^= 1 // Distinct libraries must both survive content deduplication.
	const source = "assets/stage.apk"
	archive := embeddedTestZIP(t,
		embeddedTestZIPEntry{name: "lib/arm64-v8a/libspake2.so", data: spake},
		embeddedTestZIPEntry{name: "lib/arm64-v8a/libcontrol.so", data: control})
	containerHash := sha256.Sum256(archive)
	containerID := hex.EncodeToString(containerHash[:])
	// Asset recovery names the parent APK by content hash. Its manifest
	// and native members must retain that same container namespace.
	container := "recovered_code/" + containerID + ".apk"
	images := map[string][]byte{
		container + "!/lib/arm64-v8a/libspake2.so":  spake,
		container + "!/lib/arm64-v8a/libcontrol.so": control,
	}
	if err := os.WriteFile(filepath.Join(assetDir, "stage.apk"), archive, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := leanPipelineConfig(t)
	cfg.OutputDir = t.TempDir()
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.result = types.NewAnalysisResult(root)
	p.recoverEmbeddedCode(context.Background())
	if p.result.Files[container+"!/AndroidManifest.xml"] == nil {
		t.Fatal("owning recovered APK manifest was not scanned")
	}

	if len(p.result.MachineCodeReports) != len(images) {
		t.Fatalf("embedded APK native queue was not scanned: reports=%+v recovery=%+v", p.result.MachineCodeReports, p.result.CodeRecovery)
	}
	for _, report := range p.result.MachineCodeReports {
		image, exists := images[report.Target]
		if !exists || report.Format != "elf" || report.Size != int64(len(image)) {
			t.Fatalf("native scan lost its owning APK/member identity: %+v", report)
		}
		manifest, abi, valid := nativeADBPackageScope(root, report.Target)
		if !valid || manifest != container+"!/AndroidManifest.xml" || abi != "arm64-v8a" {
			t.Fatalf("native report cannot supply scoped APK correlation: target=%q manifest=%q abi=%q valid=%t", report.Target, manifest, abi, valid)
		}
	}
	summary := p.result.CodeRecovery
	if summary == nil || summary.NativePayloads != len(images) {
		t.Fatalf("native recovery inventory lost: %+v", summary)
	}
	saved, parentFound := 0, false
	for _, artifact := range summary.Artifacts {
		if artifact.Kind == "apk" && artifact.SHA256 == containerID && artifact.Metadata["source_path"] == source {
			parentFound = true
		}
		if artifact.Kind != "elf" {
			continue
		}
		image, exists := images[artifact.Metadata["source_path"]]
		if !exists || artifact.Metadata["execution"] != "not executed" {
			t.Fatalf("saved artifact lost original source/provenance: %+v", artifact)
		}
		digest := sha256.Sum256(image)
		if artifact.SHA256 != hex.EncodeToString(digest[:]) || artifact.Metadata["parent_sha256"] != containerID {
			t.Fatalf("native artifact lost content/container identity: %+v", artifact)
		}
		expected := filepath.Join(cfg.OutputDir, "recovered_code", artifact.SHA256+".so")
		if artifact.Metadata["local_path"] != expected {
			t.Fatalf("native artifact output path changed: got %q want %q", artifact.Metadata["local_path"], expected)
		}
		body, err := os.ReadFile(expected)
		if err != nil || !bytes.Equal(body, image) {
			t.Fatalf("native artifact was not saved intact: %s: %v", expected, err)
		}
		saved++
	}
	if saved != len(images) || !parentFound {
		t.Fatalf("saved %d native artifacts, want %d", saved, len(images))
	}
}
