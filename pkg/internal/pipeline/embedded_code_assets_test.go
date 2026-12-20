package pipeline

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func compressEmbeddedTestAsset(t *testing.T, data []byte, format string) []byte {
	t.Helper()
	var out bytes.Buffer
	if format == "gzip" {
		writer := gzip.NewWriter(&out)
		_, _ = writer.Write(data)
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		writer := zlib.NewWriter(&out)
		_, _ = writer.Write(data)
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return out.Bytes()
}

func TestOversizedAssetStillGetsBoundedEntropySample(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "assets")
	if err := os.Mkdir(directory, 0755); err != nil {
		t.Fatal(err)
	}
	block := make([]byte, 256)
	for i := range block {
		block[i] = byte(i)
	}
	data := bytes.Repeat(block, embeddedCodeMaxBytes/len(block)+1)
	if err := os.WriteFile(filepath.Join(directory, "opaque"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "text"), bytes.Repeat([]byte{'a'}, 1<<20), 0600); err != nil {
		t.Fatal(err)
	}
	assets, samples, issues := readEmbeddedAssets(root)
	if len(assets) != 1 || len(samples) != 1 || len(issues) != 1 {
		t.Fatalf("loaded %d assets, samples=%+v, issues=%+v", len(assets), samples, issues)
	}
	if samples[0].Path != "assets/opaque" || samples[0].Size != int64(len(data)) ||
		samples[0].SampleBytes != 96<<10 || samples[0].MinEntropy != 8 || issues[0].Source != samples[0].Path {
		t.Fatalf("unexpected bounded inspection: samples=%+v, issues=%+v", samples, issues)
	}
}

func TestEmbeddedAssetCodeUsesContentAcrossFormats(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		data       []byte
	}{
		{"assets/photo.png", "dex", embeddedTestDEX()},
		{"assets/settings.cache", "elf", embeddedTestELF()},
		{"assets/profile.dat", "apk", embeddedTestZIP(t)},
		{"assets/code.dex", "dex", embeddedTestDEX()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{tc.name: tc.data})
			if len(issues) != 0 {
				t.Fatalf("valid image rejected: %+v", issues)
			}
			if len(payloads) != 1 || payloads[0].kind != tc.kind || !bytes.Equal(payloads[0].data, tc.data) || payloads[0].source != tc.name {
				t.Fatalf("asset code not identified: %+v", payloads)
			}
		})
	}
	for _, format := range []string{"gzip", "zlib"} {
		for _, image := range [][]byte{embeddedTestDEX(), embeddedTestELF(), embeddedTestZIP(t)} {
			compressed := compressEmbeddedTestAsset(t, image, format)
			payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{"assets/data.bin": compressed})
			if len(issues) != 0 || len(payloads) != 1 || !bytes.Equal(payloads[0].data, image) || !strings.Contains(payloads[0].algorithm, format) {
				t.Fatalf("%s wrapped image not recovered: %+v / %+v", format, payloads, issues)
			}
		}
	}
}

func TestStandaloneAssetDEXWithoutLoaderEntersPipeline(t *testing.T) {
	source := `.class public Lfixture/AssetPayload;
.super Ljava/lang/Object;
.method public static run()V
    .registers 1
    const-string v0, "standalone asset DEX marker"
    invoke-static {v0}, Lfixture/AssetPayload;->use(Ljava/lang/String;)V
    return-void
.end method
.method public static use(Ljava/lang/String;)V
    .registers 1
    return-void
.end method`
	dex, warnings, err := apkloader.AssembleSmaliText("AssetPayload.smali", source, 0)
	if err != nil {
		t.Fatalf("fixture assembly: %v / %v", err, warnings)
	}
	root := t.TempDir()
	assetDir := filepath.Join(root, "assets")
	if err := os.MkdirAll(assetDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "payload.dex"), dex, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := leanPipelineConfig(t)
	cfg.EnableCallGraph = true
	cfg.OutputDir = t.TempDir()
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if result.CodeRecovery == nil || result.CodeRecovery.DEXPayloads != 1 || result.CodeRecovery.RecoveredClasses != 1 || result.CodeRecovery.RecoveredMethods != 2 {
		t.Fatalf("standalone asset DEX was not scanned: %+v", result.CodeRecovery)
	}
	if result.CallGraph == nil || len(result.CallGraph.Nodes) < 2 {
		t.Fatal("standalone asset DEX methods missing from call graph")
	}
}

func TestAssetInventoryLimitIsVisibleWithoutLoaderMarkers(t *testing.T) {
	root := t.TempDir()
	assetDir := filepath.Join(root, "assets")
	if err := os.MkdirAll(assetDir, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= embeddedAssetMaxFiles; i++ {
		if err := os.WriteFile(filepath.Join(assetDir, fmt.Sprintf("resource-%02d.txt", i)), []byte("ordinary resource"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := NewPipeline(leanPipelineConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	p.result = types.NewAnalysisResult(root)
	p.recoverEmbeddedCode(context.Background())
	summary := p.result.CodeRecovery
	if summary == nil || summary.Status != "incomplete" || summary.Budgeted == 0 || len(summary.Issues) != 1 || !strings.Contains(summary.Issues[0].Reason, "inventory budget") {
		t.Fatalf("limited inventory was hidden without loader markers: %+v", summary)
	}
	if profile := rating.ComputeResultProfile(p.result); !profile.Inconclusive || profile.OverallLevel != "UNKNOWN" || profile.OverallScore != 0 {
		t.Fatalf("inventory limitation was treated as safety or malware evidence: %+v", profile)
	}
}

func TestNumberedAssetChunksRecoverValidatedJarDEX(t *testing.T) {
	dex := embeddedTestDEX()
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	entry, err := writer.Create("classes.dex")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write(dex); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	jar := archive.Bytes()
	cut1, cut2 := 13, len(jar)-17
	assets := map[string][]byte{
		// Deliberately use a map and lexical-confusing names: natural numeric
		// ordering must reconstruct 2, then 10, then 100.
		"assets/shards/100.part": append([]byte(nil), jar[cut2:]...),
		"assets/shards/2.part":   append([]byte(nil), jar[:cut1]...),
		"assets/shards/10.part":  append([]byte(nil), jar[cut1:cut2]...),
	}
	payloads, issues := discoverEmbeddedAssetCode(assets)
	if len(issues) != 0 || len(payloads) != 1 {
		t.Fatalf("numbered archive parts not recovered: payloads=%+v issues=%+v", payloads, issues)
	}
	wantSource := "assets/shards/[numeric-shards:2.part,10.part,100.part]!/classes.dex"
	if payloads[0].kind != "dex" || !bytes.Equal(payloads[0].data, dex) || payloads[0].source != wantSource {
		t.Fatalf("wrong recovered payload/provenance: %+v", payloads[0])
	}
	if !strings.Contains(payloads[0].algorithm, "numeric-order") || !strings.Contains(payloads[0].algorithm, "checksum") {
		t.Fatalf("archive validation method not recorded: %q", payloads[0].algorithm)
	}
}

func TestEmbeddedCompressedAssetRejectsCorruptionTrailingAndExpansion(t *testing.T) {
	for _, format := range []string{"gzip", "zlib"} {
		valid := compressEmbeddedTestAsset(t, embeddedTestDEX(), format)
		for _, corrupted := range [][]byte{
			append(append([]byte(nil), valid...), 7),
			valid[:len(valid)-2],
			append(append([]byte(nil), valid...), valid...),
		} {
			if body, _, err := embeddedCompressedAsset(corrupted, embeddedCodeMaxBytes); err == nil {
				t.Fatalf("%s corrupt stream admitted: %d bytes", format, len(body))
			}
			if payloads, _ := discoverEmbeddedAssetCode(map[string][]byte{"assets/data": corrupted}); len(payloads) != 0 {
				t.Fatal("corrupt compressed executable entered analysis")
			}
		}
		if body, _, err := embeddedCompressedAsset(valid, 128); err == nil || len(body) > 129 {
			t.Fatalf("%s expansion was not bounded: %d / %v", format, len(body), err)
		}
		invalidChecksum := append([]byte(nil), valid...)
		invalidChecksum[len(invalidChecksum)-1] ^= 1
		if payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{"assets/data": invalidChecksum}); len(payloads) != 0 || len(issues) != 1 {
			t.Fatalf("%s checksum failure hidden: %d / %+v", format, len(payloads), issues)
		}
	}
}

func TestEmbeddedAssetsIgnoreOrdinaryContent(t *testing.T) {
	var ordinaryZIP bytes.Buffer
	writer := zip.NewWriter(&ordinaryZIP)
	file, _ := writer.Create("readme.txt")
	_, _ = file.Write([]byte("harmless document"))
	_ = writer.Close()
	assets := map[string][]byte{
		"assets/logo.png":     {137, 'P', 'N', 'G'},
		"assets/settings.txt": []byte("ordinary content"),
		"assets/document.zip": ordinaryZIP.Bytes(),
		"assets/help.gz":      compressEmbeddedTestAsset(t, []byte("ordinary compressed help text"), "gzip"),
	}
	if payloads, issues := discoverEmbeddedAssetCode(assets); len(payloads) != 0 || len(issues) != 0 {
		t.Fatalf("ordinary resources classified as code: %+v / %+v", payloads, issues)
	}
	dex := embeddedTestDEX()
	dex[len(dex)-1] ^= 1
	if payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{"assets/fake": dex}); len(payloads) != 0 || len(issues) != 1 {
		t.Fatal("checksum-corrupt code not recorded as unresolved")
	}
}

func TestEmbeddedLoaderGateIncludesXOROnlyAndBase64Code(t *testing.T) {
	for _, marker := range []string{"Ldalvik/system/InMemoryDexClassLoader;", "Ldalvik/system/DexClassLoader;", "Landroid/util/Base64;", "Ljava/util/Base64;"} {
		if !embeddedAssetsContainLoader([]byte("dex\n035\x00" + marker)) {
			t.Errorf("loader gate missed %s", marker)
		}
	}
	if embeddedAssetsContainLoader([]byte("ordinary data")) {
		t.Fatal("ordinary data passed loader gate")
	}
}

func TestEmbeddedDisguisedDEXEntersPipelineAndCallGraph(t *testing.T) {
	source := `.class public Lfixture/Hidden;
.super Ljava/lang/Object;
.method public static run()V
    .registers 1
    const-string v0, "payload marker"
    invoke-static {v0}, Lfixture/Hidden;->use(Ljava/lang/String;)V
    return-void
.end method
.method public static use(Ljava/lang/String;)V
    .registers 1
    return-void
.end method`
	dex, warnings, err := apkloader.AssembleSmaliText("Hidden.smali", source, 0)
	if err != nil {
		t.Fatalf("fixture assembly: %v / %v", err, warnings)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "photo.cache"), compressEmbeddedTestAsset(t, dex, "gzip"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := leanPipelineConfig(t)
	cfg.EnableCallGraph = true
	cfg.OutputDir = t.TempDir()
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	recovery := result.CodeRecovery
	if recovery == nil || recovery.DEXPayloads != 1 || recovery.RecoveredClasses != 1 || recovery.RecoveredMethods != 2 || recovery.UnresolvedSources != 0 {
		t.Fatalf("hidden code did not enter main pipeline: %+v", recovery)
	}
	if result.CallGraph == nil || len(result.CallGraph.Nodes) < 2 {
		t.Fatal("hidden methods missing from call graph")
	}
	hash := sha256.Sum256(dex)
	artifact := recovery.Artifacts[0]
	if artifact.SHA256 != hex.EncodeToString(hash[:]) || artifact.Metadata["source_path"] != "assets/photo.cache" {
		t.Fatalf("hidden-code provenance lost: %+v", artifact)
	}
	if body, err := os.ReadFile(artifact.Metadata["local_path"]); err != nil || !bytes.Equal(body, dex) {
		t.Fatal("verified original DEX not preserved")
	}
	if profile := rating.ComputeResultProfile(result); profile.OverallScore != 0 {
		t.Fatalf("benign hidden fixture raised risk: %+v", profile)
	}
}

func TestNumberedAssetChunkDEXEntersPipelineAndCallGraph(t *testing.T) {
	source := `.class public Lfixture/ShardHidden;
.super Ljava/lang/Object;
.method public static run()V
    .registers 1
    const-string v0, "sharded payload marker"
    invoke-static {v0}, Lfixture/ShardHidden;->use(Ljava/lang/String;)V
    return-void
.end method
.method public static use(Ljava/lang/String;)V
    .registers 1
    return-void
.end method`
	dex, warnings, err := apkloader.AssembleSmaliText("ShardHidden.smali", source, 0)
	if err != nil {
		t.Fatalf("fixture assembly: %v / %v", err, warnings)
	}
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	entry, err := writer.Create("classes.dex")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write(dex); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	jar := archive.Bytes()
	cut1, cut2 := 11, len(jar)-19
	parts := map[string][]byte{
		"283.mp4":  append([]byte(nil), jar[:cut1]...),
		"1611.mp4": append([]byte(nil), jar[cut1:cut2]...),
		"2240.mp4": append([]byte(nil), jar[cut2:]...),
	}
	root := t.TempDir()
	assetDir := filepath.Join(root, "assets", "files", "shards")
	if err := os.MkdirAll(assetDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range parts {
		if err := os.WriteFile(filepath.Join(assetDir, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := leanPipelineConfig(t)
	cfg.EnableCallGraph = true
	cfg.OutputDir = t.TempDir()
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	recovery := result.CodeRecovery
	if recovery == nil || recovery.DEXPayloads != 1 || recovery.RecoveredClasses != 1 || recovery.RecoveredMethods != 2 || recovery.UnresolvedSources != 0 {
		t.Fatalf("sharded hidden code did not enter main pipeline: %+v", recovery)
	}
	if result.CallGraph == nil || len(result.CallGraph.Nodes) < 2 {
		t.Fatal("methods from sharded DEX missing from call graph")
	}
	hash := sha256.Sum256(dex)
	artifact := recovery.Artifacts[0]
	if artifact.SHA256 != hex.EncodeToString(hash[:]) || artifact.Metadata["source_path"] != "assets/files/shards/[numeric-shards:283.mp4,1611.mp4,2240.mp4]!/classes.dex" {
		t.Fatalf("sharded-code provenance lost: %+v", artifact)
	}
	if !strings.Contains(artifact.Metadata["algorithm"], "numeric-order") {
		t.Fatalf("shard recovery algorithm not recorded: %+v", artifact.Metadata)
	}
	if coverage := artifact.DEXAnalysis; coverage == nil || *coverage != (types.RecoveredDEXAnalysis{TotalClasses: 1, AnalyzedClasses: 1, AnalyzedMethods: 2}) {
		t.Fatalf("per-file analysis coverage missing: %+v", coverage)
	}
	if body, err := os.ReadFile(artifact.Metadata["local_path"]); err != nil || !bytes.Equal(body, dex) {
		t.Fatal("validated reconstructed DEX not preserved")
	}
	if profile := rating.ComputeResultProfile(result); profile.OverallScore != 0 {
		t.Fatalf("benign sharded fixture raised risk: %+v", profile)
	}
}
