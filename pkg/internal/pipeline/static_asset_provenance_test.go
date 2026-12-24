package pipeline

import (
	"context"
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/types"
)

func TestStaticDecodedAssetsRetainSeparateContainerProvenance(t *testing.T) {
	for _, sameContent := range []bool{false, true} {
		t.Run(map[bool]string{false: "different plaintext", true: "same plaintext"}[sameContent], func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.EnableContentCache = false
			cfg.OutputDir = t.TempDir()
			p, err := NewPipeline(cfg)
			if err != nil {
				t.Fatal(err)
			}
			p.result = types.NewAnalysisResult("fixture.apk")
			first := staticRecoveredAsset{Name: "assets/launcher.html", Kind: "html", Data: []byte("<html><body>first</body></html>"), Source: "recovered_code/first.dex#code/Loader.smali", Decryptor: "Lapp/Loader;->decode([BLjava/lang/String;)[B", Owner: "recovered_code/first.apk", ParentSHA256: "first", Line: 42}
			second := first
			second.Owner, second.ParentSHA256, second.Source = "recovered_code/second.apk", "second", "recovered_code/second.dex#code/Loader.smali"
			if !sameContent {
				second.Data = []byte("<html><body>second</body></html>")
			}
			p.processStaticRecoveredAsset(context.Background(), first)
			p.processStaticRecoveredAsset(context.Background(), second)
			if len(p.result.Files) != 2 || len(p.result.CodeRecovery.Artifacts) != 2 {
				t.Fatalf("container provenance overwritten: files=%d artifacts=%d", len(p.result.Files), len(p.result.CodeRecovery.Artifacts))
			}
			ids := make(map[string]bool)
			for _, asset := range []staticRecoveredAsset{first, second} {
				path := asset.Owner + "!/" + asset.Name
				file := p.result.Files[path+"!/static-decoded.html"]
				if file == nil || len(file.RecoveredArtifacts) != 1 {
					t.Fatalf("missing scoped HTML %s", path)
				}
				artifact := file.RecoveredArtifacts[0]
				if artifact.Metadata["source_path"] != path || artifact.Metadata["source_container"] != asset.Owner || artifact.Metadata["parent_sha256"] != asset.ParentSHA256 || artifact.Metadata["source_code"] != asset.Source {
					t.Fatalf("lost source metadata: %+v", artifact.Metadata)
				}
				if ids[artifact.ID] {
					t.Fatal("different container provenance reused the artifact identity")
				}
				ids[artifact.ID] = true
				data, err := os.ReadFile(artifact.Metadata["local_path"])
				if err != nil || string(data) != string(asset.Data) || !strings.HasSuffix(artifact.Metadata["local_path"], ".html.txt") {
					t.Fatalf("inert HTML output missing or changed: %v", err)
				}
			}
			// Re-discovery by another sibling retains one record per asset owner.
			first.Source = "recovered_code/sibling.dex#code/Loader.smali"
			p.processStaticRecoveredAsset(context.Background(), first)
			if len(p.result.Files) != 2 || len(p.result.CodeRecovery.Artifacts) != 2 {
				t.Fatal("sibling DEX duplicated the same container asset")
			}
		})
	}
}

func TestStaticDecodedAssetOwnerFollowsNearestAPKAndRejectsBrokenAncestry(t *testing.T) {
	p := &Pipeline{result: types.NewAnalysisResult("fixture.apk")}
	p.result.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "apk", SHA256: "nested", Metadata: map[string]string{"parent_sha256": "outer-dex"}},
		{Kind: "dex", SHA256: "sibling-one", Metadata: map[string]string{"parent_sha256": "nested"}},
		{Kind: "dex", SHA256: "sibling-two", Metadata: map[string]string{"parent_sha256": "nested"}},
		{Kind: "dex", SHA256: "mdx-one"},
		{Kind: "dex", SHA256: "cycle-a", Metadata: map[string]string{"parent_sha256": "cycle-b"}},
		{Kind: "dex", SHA256: "cycle-b", Metadata: map[string]string{"parent_sha256": "cycle-a"}},
	}}
	for _, parent := range []string{"nested", "sibling-one", "sibling-two"} {
		owner, hash := p.staticAssetContainer(embeddedCodeWork{parent: parent})
		if owner != "recovered_code/nested.apk" || hash != "nested" {
			t.Fatalf("wrong asset owner for %s: %s %s", parent, owner, hash)
		}
	}
	for _, parent := range []string{"", "mdx-one"} {
		owner, hash := p.staticAssetContainer(embeddedCodeWork{parent: parent})
		if owner != "outer" || hash != "" {
			t.Fatalf("root/sibling MDX invented a new asset owner: %s %s", owner, hash)
		}
	}
	for _, parent := range []string{"missing", "cycle-a"} {
		owner, hash := p.staticAssetContainer(embeddedCodeWork{parent: parent})
		if owner == "outer" || hash != parent {
			t.Fatalf("unresolved ancestry borrowed outer scope: %s %s", owner, hash)
		}
	}
}
