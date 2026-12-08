package pipeline

import (
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func opaqueClusterFixture(t *testing.T, names []string, header string) *types.AnalysisResult {
	t.Helper()
	root := t.TempDir()
	rng := rand.New(rand.NewSource(17))
	for _, name := range names {
		data := make([]byte, 4096)
		if _, err := rng.Read(data); err != nil {
			t.Fatal(err)
		}
		copy(data, header)
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return types.NewAnalysisResult(root)
}

func TestOpaqueClustersKeepPathsAndRequireIndependentCorroboration(t *testing.T) {
	r := opaqueClusterFixture(t, []string{
		"assets/whyrzl/zypiucsr.db", "assets/whyrzl/ohlqhvlh.cache", "assets/whyrzl/hmlbuwcl.bin",
		"res/8T.bin", "res/KC.bin", "res/L1.bin", "res/Y-.bin", "res/e3.bin",
	}, "")
	plain := opaquePayloadClusterFindings(r, nil)
	if len(plain) != 2 {
		t.Fatalf("missed assets/res clusters: %+v", plain)
	}
	for _, item := range plain {
		if item.Kind != finding.KindInventory || item.Severity != "info" || len(item.Evidence) < 3 {
			t.Fatalf("entropy alone established malware or lost paths: %+v", item)
		}
	}
	corroborated := opaquePayloadClusterFindings(r, []finding.Finding{{ID: "phantom", RuleID: phantomComponentRule, Description: "Custom manifest components absent from visible DEX"}})
	if len(corroborated) != 2 {
		t.Fatal("corroboration changed inventory")
	}
	for _, item := range corroborated {
		if item.Kind != finding.KindMalware || item.Severity != "high" || len(item.SupportingFindings) != 1 || item.SupportingFindings[0] != "phantom" {
			t.Fatalf("independent evidence was not linked: %+v", item)
		}
	}
}

func TestOpaqueClustersExcludeKnownFormatsAndIsolatedBlobs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		paths  []string
		header string
	}{
		{"sqlite", []string{"assets/whyrzl/zypiucsr.db", "assets/whyrzl/ohlqhvlh.db", "assets/whyrzl/hmlbuwcl.db"}, "SQLite format 3\x00"},
		{"png", []string{"res/8T.bin", "res/KC.bin", "res/L1.bin"}, "\x89PNG\r\n\x1a\n"},
		{"zip", []string{"res/8T.bin", "res/KC.bin", "res/L1.bin"}, "PK\x03\x04"},
		{"two_candidates", []string{"res/8T.bin", "res/KC.bin"}, ""},
		{"readable_asset_paths", []string{"assets/database/customer.db", "assets/database/settings.db", "assets/database/accounts.db"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if items := opaquePayloadClusterFindings(opaqueClusterFixture(t, tc.paths, tc.header), nil); len(items) != 0 {
				t.Fatalf("ordinary or isolated data became a cluster: %+v", items)
			}
		})
	}
}
