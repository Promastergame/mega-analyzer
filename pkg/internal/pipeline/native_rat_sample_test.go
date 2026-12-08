package pipeline

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkzip"
	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/matcher"
	"mega-analyzer/pkg/internal/types"
)

// This private fixture is optional. Only the manifest and two native members
// are read and statically inspected; sample code is never loaded or executed.
func TestNativeRATLocalAPKPipeline(t *testing.T) {
	sample := filepath.Join("..", "..", "..", "viruses", "8b5d8e9233e06451ba1bcee8d24d2edec0d332877a24fe6750e86ef94a2256e8.apk")
	if _, err := os.Stat(sample); os.IsNotExist(err) {
		t.Skip("local APK fixture unavailable")
	} else if err != nil {
		t.Fatal(err)
	}
	archive, err := apkzip.OpenReader(sample)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	const nativePath = "lib/arm64-v8a/libgBI1G7IhO7oDobyNoVIbAfMDWvk9q7Sf.so"
	names := []string{"AndroidManifest.xml", "lib/arm64-v8a/libspake2.so", nativePath}
	members := make(map[string][]byte)
	for _, entry := range archive.File {
		wanted := false
		for _, name := range names {
			wanted = wanted || entry.Name == name
		}
		if !wanted {
			continue
		}
		if _, duplicate := members[entry.Name]; duplicate {
			t.Fatalf("ambiguous local fixture member: %s", entry.Name)
		}
		reader, err := entry.Open()
		if err != nil {
			t.Fatalf("open %s: %v", entry.Name, err)
		}
		data, readErr := io.ReadAll(io.LimitReader(reader, 8<<20+1))
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil || len(data) > 8<<20 || uint64(len(data)) != entry.UncompressedSize64 {
			t.Fatalf("read/CRC verification failed for %s: bytes=%d declared=%d read=%v close=%v", entry.Name, len(data), entry.UncompressedSize64, readErr, closeErr)
		}
		members[entry.Name] = data
	}
	for _, name := range names {
		if len(members[name]) == 0 {
			t.Fatalf("required local fixture member unavailable: %s", name)
		}
	}
	cfg := &config.Config{}
	patternMatcher, err := matcher.NewMatcher(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{config: cfg, result: types.NewAnalysisResult(""), stats: NewPipelineStats(),
		matcher: patternMatcher, filter: filter.NewFilter(), builtinDetectors: []FileDetector{NewManifestInfoDetector()}}
	const source = "sample.apk"
	p.scanEmbeddedManifest(context.Background(), members["AndroidManifest.xml"], source)
	if len(p.result.RecoveredManifests) != 1 {
		t.Fatal("local manifest was not decoded")
	}
	for _, name := range names[1:] {
		p.scanEmbeddedNative(embeddedCodePayload{kind: "elf", data: members[name], source: source + "!/" + name})
	}
	if len(p.result.MachineCodeReports) != 2 {
		t.Fatalf("native scan coverage=%d, want 2", len(p.result.MachineCodeReports))
	}
	seen := make(map[string]types.MachineCodeFinding)
	for _, report := range p.result.MachineCodeReports {
		if report.Target != source+"!/"+nativePath {
			continue
		}
		for _, item := range report.Findings {
			seen[item.RuleID] = item
		}
	}
	for rule, severity := range map[string]string{"native.elf_trailing_overlay": "medium", "native.c2_rat_profile": "high"} {
		if item, ok := seen[rule]; !ok || item.Severity != severity {
			t.Fatalf("machine-code finding %s missing or wrong severity: %+v", rule, item)
		}
	}
	overlay := seen["native.elf_trailing_overlay"]
	if overlay.FileOffset == nil || *overlay.FileOffset != 0x25d918 || !strings.Contains(overlay.Evidence, "overlay_bytes=1949551;") {
		t.Fatalf("overlay boundary/size was not preserved: %+v", overlay)
	}
	file := p.result.Files[source+"!/"+nativePath]
	if file == nil {
		t.Fatal("native pipeline file findings missing")
	}
	for rule, severity := range map[string]types.Severity{"native.elf_trailing_overlay": types.SeverityMedium, "native.c2_rat_profile": types.SeverityHigh} {
		found := false
		for _, item := range file.Matches {
			if item.Metadata["rule_id"] == rule {
				found = item.Severity == severity && item.Metadata["finding_kind"] == "malware"
				if !found {
					t.Fatalf("pipeline lost native finding assessment: %+v", item)
				}
			}
		}
		if !found {
			t.Fatalf("pipeline finding missing: %s", rule)
		}
	}
	grant := androidNativeADBGrantFindings(p.result)
	if len(grant) != 1 || grant[0].RuleID != "native.wireless_adb_self_grant" || grant[0].Severity != "high" || grant[0].Kind != finding.KindMalware {
		t.Fatalf("same-APK native grant correlation missing: %+v", grant)
	}
	t.Logf("three static detections retained; overlay starts at 0x%x with 1949551 bytes", *overlay.FileOffset)
}
