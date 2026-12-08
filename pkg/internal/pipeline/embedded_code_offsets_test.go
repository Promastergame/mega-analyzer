package pipeline

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func embeddedOffsetTestPNG(t *testing.T) []byte {
	t.Helper()
	var picture bytes.Buffer
	if err := png.Encode(&picture, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	return picture.Bytes()
}

func embeddedOffsetTestJAR(t *testing.T, data []byte) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	entry, err := writer.CreateHeader(&zip.FileHeader{Name: "classes.dex", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func TestEmbeddedOffsetImagesKeepExactExtentAndProvenance(t *testing.T) {
	prefix := embeddedOffsetTestPNG(t)
	dex := embeddedTestDEX()
	for _, tc := range []struct {
		name, kind, suffix string
		image, want        []byte
	}{
		{"dex", "dex", "", dex, dex},
		{"elf", "elf", "", embeddedTestELF(), embeddedTestELF()},
		{"jar", "dex", "!/classes.dex", embeddedOffsetTestJAR(t, dex), dex},
		{"apk", "apk", "", embeddedTestZIP(t), embeddedTestZIP(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := append(append(append([]byte(nil), prefix...), tc.image...), []byte("ordinary trailing bytes")...)
			payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{"assets/photo.png": body})
			if len(issues) != 0 || len(payloads) != 1 {
				t.Fatalf("image not carved: payloads=%d issues=%+v", len(payloads), issues)
			}
			payload := payloads[0]
			wantSource := fmt.Sprintf("assets/photo.png#offset=0x%x%s", len(prefix), tc.suffix)
			if payload.kind != tc.kind || !bytes.Equal(payload.data, tc.want) || payload.source != wantSource {
				t.Fatalf("wrong image/provenance: %+v", payload)
			}
		})
	}
	// A standalone JAR needs no manifest or loader marker to expose its code.
	if payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{"assets/data": embeddedOffsetTestJAR(t, dex)}); len(payloads) != 1 || len(issues) != 0 {
		t.Fatalf("standalone JAR not inspected: %d / %+v", len(payloads), issues)
	}
}

func TestEmbeddedOffsetRejectsMagicCollisionsAndCorruption(t *testing.T) {
	prefix := embeddedOffsetTestPNG(t)
	dex := embeddedTestDEX()
	dex[len(dex)-1] ^= 1
	elf := embeddedTestELF()
	binary.LittleEndian.PutUint64(elf[96:104], uint64(len(elf)+1))
	jar := embeddedOffsetTestJAR(t, embeddedTestDEX())
	// Corrupt the stored executable while preserving the archive directory.
	jar[30+len("classes.dex")+120] ^= 1
	for _, bad := range [][]byte{[]byte("dex\nPNG metadata"), []byte("\x7fELFmetadata"), []byte("PK\x03\x04metadata"), dex, elf, jar} {
		body := append(append([]byte(nil), prefix...), bad...)
		payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{"assets/logo.png": body})
		if len(payloads) != 0 || len(issues) != 0 {
			t.Fatalf("unvalidated offset magic classified as code: %d / %+v", len(payloads), issues)
		}
	}
}

func TestEmbeddedPNGWithDEXPreservesCodeLevelFinding(t *testing.T) {
	source := `.class public Lfixture/OffsetLoader;
.super Ljava/lang/Object;
.method public static run()V
    .registers 6
    const-string v1, "/sdcard/Download/payload.jar"
    const/4 v2, 0x0
    const/4 v3, 0x0
    const/4 v4, 0x0
    new-instance v0, Ldalvik/system/DexClassLoader;
    invoke-direct {v0, v1, v2, v3, v4}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    return-void
.end method`
	dex, warnings, err := apkloader.AssembleSmaliText("OffsetLoader.smali", source, 0)
	if err != nil {
		t.Fatalf("fixture assembly: %v / %v", err, warnings)
	}
	prefix := embeddedOffsetTestPNG(t)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "photo.png"), append(prefix, dex...), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := leanPipelineConfig(t)
	cfg.OutputDir = t.TempDir()
	cfg.EnableCallGraph = true
	pipeline, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := pipeline.Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	recovery := result.CodeRecovery
	if recovery == nil || recovery.DEXPayloads != 1 || recovery.RecoveredClasses != 1 || recovery.RecoveredMethods != 1 || recovery.UnresolvedSources != 0 {
		t.Fatalf("appended executable not scanned: %+v", recovery)
	}
	if recovery.Artifacts[0].Metadata["source_path"] != fmt.Sprintf("assets/photo.png#offset=0x%x", len(prefix)) {
		t.Fatalf("offset provenance lost: %+v", recovery.Artifacts[0])
	}
	if result.CallGraph == nil || len(result.CallGraph.Nodes) == 0 {
		t.Fatal("recovered method missing from graph")
	}
	found := false
	for _, file := range result.Files {
		for _, match := range file.Matches {
			if match.Category == types.CategoryDynamicLoad && (match.Severity == types.SeverityHigh || match.Severity == types.SeverityCritical) && match.Metadata["recovered_artifact_sha256"] != "" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("media inventory downgrade hid actual external-path DEX loading")
	}
	if profile := rating.ComputeResultProfile(result); profile.OverallScore == 0 {
		t.Fatalf("code-level finding did not affect risk: %+v", profile)
	}
}

func embeddedOffsetTestUnsupportedDEX() []byte {
	// Empty standalone DEX 041 with header and map-list entries. Version 041
	// has a 120-byte header; this is not a renamed 035 image.
	data := make([]byte, 148)
	copy(data, "dex\n041\x00")
	binary.LittleEndian.PutUint32(data[36:40], 120)
	binary.LittleEndian.PutUint32(data[40:44], 0x12345678)
	binary.LittleEndian.PutUint32(data[52:56], 120)
	binary.LittleEndian.PutUint32(data[104:108], 28)
	binary.LittleEndian.PutUint32(data[108:112], 120)
	binary.LittleEndian.PutUint32(data[112:116], uint32(len(data)))
	binary.LittleEndian.PutUint32(data[120:124], 2)
	binary.LittleEndian.PutUint32(data[128:132], 1)
	binary.LittleEndian.PutUint16(data[136:138], 0x1000)
	binary.LittleEndian.PutUint32(data[140:144], 1)
	binary.LittleEndian.PutUint32(data[144:148], 120)
	embeddedResealTestDEX(data)
	return data
}

func TestEmbeddedOffsetUnsupportedDEXIsIncompleteInsteadOfSafe(t *testing.T) {
	unsupported := embeddedOffsetTestUnsupportedDEX()
	for _, body := range [][]byte{unsupported, embeddedOffsetTestJAR(t, unsupported), append(embeddedOffsetTestPNG(t), embeddedOffsetTestJAR(t, unsupported)...)} {
		payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{"assets/content": body})
		if len(payloads) != 0 || len(issues) != 1 || !strings.Contains(issues[0].Reason, "version 041") {
			t.Fatalf("unsupported DEX not exposed across containers: %d / %+v", len(payloads), issues)
		}
	}
	corrupt := append([]byte(nil), unsupported...)
	corrupt[len(corrupt)-1] ^= 1
	if payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{"assets/photo.png": append(embeddedOffsetTestPNG(t), corrupt...)}); len(payloads) != 0 || len(issues) != 0 {
		t.Fatalf("corrupt magic was claimed as validated unsupported DEX: %d / %+v", len(payloads), issues)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	body := append(embeddedOffsetTestPNG(t), embeddedOffsetTestUnsupportedDEX()...)
	if err := os.WriteFile(filepath.Join(root, "assets", "photo.png"), body, 0600); err != nil {
		t.Fatal(err)
	}
	pipeline, err := NewPipeline(leanPipelineConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	result, err := pipeline.Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if result.CodeRecovery == nil || result.CodeRecovery.Status != "incomplete" || result.CodeRecovery.UnresolvedSources != 1 || !strings.Contains(result.CodeRecovery.Issues[0].Reason, "version 041") {
		t.Fatalf("unsupported verified code hidden: %+v", result.CodeRecovery)
	}
	if profile := rating.ComputeResultProfile(result); !profile.Inconclusive {
		t.Fatalf("unsupported code reported as complete: %+v", profile)
	}
}

func TestEmbeddedOffsetBudgetsAreSharedAndReported(t *testing.T) {
	prefix := []byte("prefix")
	dex := embeddedTestDEX()
	assets := make(map[string][]byte)
	for i := 0; i <= embeddedCodeMaxPayloads; i++ {
		unique := append([]byte(nil), dex...)
		unique[len(unique)-1] = byte(i)
		embeddedResealTestDEX(unique)
		assets[fmt.Sprintf("assets/%02d.png", i)] = append(append([]byte(nil), prefix...), unique...)
	}
	payloads, issues := discoverEmbeddedAssetCode(assets)
	if len(payloads) != embeddedCodeMaxPayloads || len(issues) != 1 || !strings.Contains(issues[0].Reason, "budget") {
		t.Fatalf("shared payload budget hidden: %d / %+v", len(payloads), issues)
	}
	for name := range assets {
		assets[name] = append(append([]byte(nil), prefix...), dex...)
	}
	if payloads, issues := discoverEmbeddedAssetCode(assets); len(payloads) != embeddedCodeMaxPayloads+1 || len(issues) != 0 {
		t.Fatalf("copies of one payload consumed independent recovery slots: %d / %+v", len(payloads), issues)
	}
	budget := &embeddedOffsetBudget{checked: (64 << 20) - len(dex) + 1}
	if payloads, issues := discoverAssetOffsetCode(append(prefix, dex...), "assets/photo.png", budget); len(payloads) != 0 || len(issues) != 1 || !strings.Contains(issues[0].Reason, "inventory validation budget") {
		t.Fatalf("validation bytes not bounded/reported: %d / %+v", len(payloads), issues)
	}
	budget = &embeddedOffsetBudget{expanded: (64 << 20) - len(dex) + 1}
	if payloads, issues := discoverAssetOffsetCode(append(prefix, embeddedOffsetTestJAR(t, dex)...), "assets/photo.png", budget); len(payloads) != 0 || len(issues) != 1 || !strings.Contains(issues[0].Reason, "inventory ZIP expansion budget") {
		t.Fatalf("ZIP expansion not bounded/reported: %d / %+v", len(payloads), issues)
	}
	budget = &embeddedOffsetBudget{candidates: embeddedOffsetMaxCandidates}
	if payloads, issues := discoverAssetOffsetCode(append(prefix, dex...), "assets/photo.png", budget); len(payloads) != 0 || len(issues) != 1 || !strings.Contains(issues[0].Reason, "inventory validation budget") {
		t.Fatalf("candidate budget not reported: %d / %+v", len(payloads), issues)
	}
	// Too many magic strings means bounded inventory, not a claimed malformed
	// executable. A few normal collisions remain completely unflagged above.
	body := bytes.Repeat([]byte("text dex\n text "), embeddedOffsetMaxCandidates+1)
	if payloads, issues := discoverAssetOffsetCode(body, "assets/metadata", &embeddedOffsetBudget{}); len(payloads) != 0 || len(issues) != 1 || !strings.Contains(issues[0].Reason, "inventory signature budget") {
		t.Fatalf("signature limit hidden or misclassified: %d / %+v", len(payloads), issues)
	}
	// Internal strings belong to an already validated image and must not use
	// the signature budget or create incomplete coverage.
	copy(dex[112:], bytes.Repeat([]byte("dex\n"), 100))
	embeddedResealTestDEX(dex)
	if payloads, issues := discoverAssetOffsetCode(append(prefix, dex...), "assets/photo.png", &embeddedOffsetBudget{}); len(payloads) != 1 || len(issues) != 0 {
		t.Fatalf("validated image internals rescanned: %d / %+v", len(payloads), issues)
	}
}
