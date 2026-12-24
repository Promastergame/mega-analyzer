package pipeline

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/types"
)

// Optional static integration against the packed sample described in the
// beta.4 regression report. The APK is only read; it is never executed.
func TestPackedAPKResourceAndArchiveIntegration(t *testing.T) {
	sample := os.Getenv("MEGA_PACKED_APK")
	if sample == "" {
		t.Skip("set MEGA_PACKED_APK to the local packed APK fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	extractor := apkloader.NewExtractor()
	extractor.TempDir = t.TempDir()
	root, err := extractor.PrepareInputWithOptions(ctx, sample, apkloader.PrepareOptions{SkipInvalidAPKResources: true})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Workers = 2
	cfg.EnableContentCache = false
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Run(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	result.ArtifactFindings = append(result.ArtifactFindings, extractor.GetFindings()...)
	result.Run = &types.RunMetadata{APKArchive: apkloader.InspectAPKArchive(sample)}
	RefreshTypedFindings(result)
	want := map[string]bool{
		"resources.social_engineering_lure": false,
		"zip.shadowed_critical_entries":     false,
		"resources.opaque_payload_cluster":  false,
	}
	for _, item := range result.Findings {
		if _, ok := want[item.RuleID]; ok {
			want[item.RuleID] = true
			t.Logf("%s: %s — %s", item.RuleID, item.Severity, item.Description)
		}
	}
	for rule, found := range want {
		if !found {
			t.Errorf("missing integrated detection %s", rule)
		}
	}
	clusters := 0
	for _, item := range result.Findings {
		if item.RuleID == "resources.opaque_payload_cluster" {
			clusters++
			if item.Severity != "high" {
				t.Errorf("cluster did not retain corroboration: %+v", item)
			}
		}
	}
	if clusters != 2 {
		t.Errorf("expected assets and res clusters, got %d", clusters)
	}
	for path := range result.Files {
		if strings.Contains(strings.ToLower(path), "index.android.bundle") || strings.HasSuffix(strings.ToLower(path), "libnative.so") {
			t.Errorf("decoy reached file parsers: %s", path)
		}
	}
	profile := result.ResourceProfile
	if profile == nil || profile.GeneratedAttributes < 32 || profile.GeneratedRawResources < 3 || !profile.SyncAdapter || !profile.Authenticator {
		t.Fatalf("resource builder profile missing: %+v", profile)
	}
	t.Logf("coverage: %d classes, %d methods; builder: %d generated attrs, %d generated raw resources; recovered DEX: %d", result.Coverage.AnalyzedClasses, result.Coverage.AnalyzedMethods, profile.GeneratedAttributes, profile.GeneratedRawResources, result.CodeRecovery.DEXPayloads)
}
