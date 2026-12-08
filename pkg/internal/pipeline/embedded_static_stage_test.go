package pipeline

import (
	"context"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/types"
)

func TestEmbeddedStaticStageResolvesSiblingMethodsAndFields(t *testing.T) {
	caller := embeddedTestStringMethod("caller", nil, 1, 0, []uint16{0x0071, 0, 0, 0x000c, 0x0011})
	caller.ClassName = "Lapp/Caller;"
	caller.References.Methods[0] = apkloader.Method{ClassName: "Lapp/Constants;", MethodName: "host", ReturnType: "Ljava/lang/String;"}
	callee := embeddedTestStringMethod("host", nil, 1, 0, []uint16{0x0062, 0, 0x0011})
	callee.ClassName = "Lapp/Constants;"
	callee.References.Fields[0] = apkloader.Field{ClassName: "Lapp/Constants;", FieldName: "address", TypeName: "Ljava/lang/String;"}
	bundles := []*apkloader.OwnedDEXBundle{
		{Resolver: apkloader.NewOwnedMethodResolver([]apkloader.OwnedDEXMethod{caller})},
		{Resolver: apkloader.NewOwnedMethodResolver([]apkloader.OwnedDEXMethod{callee}), Statics: apkloader.NewOwnedStaticResolver(map[string]apkloader.OwnedStaticValue{
			"Lapp/Constants;->address:Ljava/lang/String;": {Kind: apkloader.StaticString, String: "https://sibling.invalid/api"},
		})},
	}
	merged := mergeEmbeddedStaticBundles(context.Background(), bundles)
	value, result, ok := apkloader.EvaluateOwnedStaticMethod(context.Background(), caller, merged.Resolver, merged.Statics, nil, embeddedPureConfig())
	if !ok || value.String != "https://sibling.invalid/api" {
		t.Fatalf("sibling method/field unavailable: %+v %+v", value, result)
	}
	isolated := mergeEmbeddedStaticBundles(context.Background(), bundles[:1])
	if _, _, ok := apkloader.EvaluateOwnedStaticMethod(context.Background(), caller, isolated.Resolver, isolated.Statics, nil, embeddedPureConfig()); ok {
		t.Fatal("unrelated stage leaked a method")
	}
	ambiguous := mergeEmbeddedStaticBundles(context.Background(), append(bundles, bundles[1]))
	if _, exists := ambiguous.Resolver.Resolve(callee.Descriptor()); exists {
		t.Fatal("duplicate class definition resolved arbitrarily")
	}
}

func TestStaticAssetSourceClassesKeepsExactSiblingDEXOwner(t *testing.T) {
	original := embeddedCodeClass{path: "smali/app/Loader.smali", class: &types.SmaliClass{Name: "app.Loader"}}
	for _, source := range []string{"classes.dex", "recovered_code/first.dex", "recovered_code/second.dex"} {
		index := &embeddedCodeIndex{source: source, classes: []embeddedCodeClass{original}}
		classes := staticAssetSourceClasses(index)
		wanted := original.path
		if strings.HasPrefix(source, "recovered_code/") {
			wanted = source + "#code/app/Loader.smali"
		}
		if len(classes) != 1 || classes[0].path != wanted || index.classes[0].path != original.path {
			t.Fatalf("wrong DEX owner or detector path mutated: source=%s classes=%+v", source, classes)
		}
	}
}

func TestStaticAssetStageRecordsScannedSourcePathAndRuntimeSelectionLimit(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.EnableContentCache = false
	cfg.OutputDir = t.TempDir()
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.result = types.NewAnalysisResult("fixture.apk")
	index := staticXORTestIndex(t, staticXORTestSmali)
	index.source = "recovered_code/fixture.dex"
	plain := []byte("<html><body>source proof</body></html>")
	p.processStaticAssetStage(context.Background(), index, embeddedCodeWork{assets: map[string][]byte{"document.conf": staticXORTestEncode(plain)}})
	if p.result.CodeRecovery == nil || len(p.result.CodeRecovery.Artifacts) != 1 {
		t.Fatalf("missing asset: %+v", p.result.CodeRecovery)
	}
	artifact := p.result.CodeRecovery.Artifacts[0]
	if artifact.Metadata["source_code"] != "recovered_code/fixture.dex#code/asset/Codec.smali" || artifact.SourceLine <= 0 {
		t.Fatalf("asset source differs from scanned recovered class: %+v", artifact)
	}
	asset := staticRecoveredAsset{Name: "assets/candidate.bt", Kind: "html", Data: plain, Proof: "actual filename pattern; runtime filename selection unverified"}
	p.processStaticRecoveredAsset(context.Background(), asset)
	artifacts := p.result.CodeRecovery.Artifacts
	if len(artifacts) != 2 || !strings.Contains(artifacts[1].Metadata["selection_limit"], "runtime filename selection is unverified") {
		t.Fatalf("runtime filename limitation omitted from structured metadata: %+v", artifacts)
	}
}

func TestEmbeddedStaticStageOnlyJoinsDEXSiblings(t *testing.T) {
	payloads := []embeddedCodePayload{{kind: "dex"}, {kind: "dex"}}
	joinEmbeddedStaticStage(payloads)
	if payloads[0].staticStage == nil || payloads[0].staticStage != payloads[1].staticStage {
		t.Fatal("validated siblings did not share one environment")
	}
	unrelated := []embeddedCodePayload{{kind: "dex"}, {kind: "apk"}}
	joinEmbeddedStaticStage(unrelated)
	if unrelated[0].staticStage != nil {
		t.Fatal("different container types were mixed")
	}
}

func TestEmbeddedStaticAssetStageCancellationRecordsIncompleteCoverage(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := &Pipeline{result: types.NewAnalysisResult("fixture.apk")}
	p.processStaticAssetStages(ctx, []embeddedStaticAssetWork{{index: &embeddedCodeIndex{}}})
	summary := p.result.CodeRecovery
	if summary == nil || summary.Status != "incomplete" || summary.Budgeted != 1 || len(summary.Issues) != 1 {
		t.Fatalf("cancelled asset evaluation lost incomplete coverage: %+v", summary)
	}
	// With no pending work cancellation alone creates no coverage issue.
	untouched := &Pipeline{result: types.NewAnalysisResult("fixture.apk")}
	untouched.processStaticAssetStages(ctx, nil)
	if untouched.result.CodeRecovery != nil {
		t.Fatal("an empty asset queue invented missing coverage")
	}
}
