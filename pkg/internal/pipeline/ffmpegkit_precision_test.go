package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

func TestFFmpegKitDoesNotProduceAppStructureOrDropperInventory(t *testing.T) {
	f := filter.NewFilter()
	r := types.NewAnalysisResult("sample.apk")
	var candidates []rules.RuleEvaluationResult
	for _, name := range []string{"a", "b"} {
		path := "recovered_code/hash.dex#code/com/arthenica/ffmpegkit/" + name + ".smali"
		classification := f.ClassifyForPipeline(filter.CanonicalSmaliPath(path))
		r.Files[path] = &types.FileAnalysis{
			Path: path, IsAppCode: classification.IsAppCode, IsLibrary: classification.IsLibrary,
			ObfuscationDensity: 0.9,
			SmaliClass:         &types.SmaliClass{Name: "Lcom/arthenica/ffmpegkit/" + name + ";"},
		}
		candidates = append(candidates, rules.RuleEvaluationResult{RuleID: "dropper_native_payload", MatchedFile: path})
	}
	if items := shortNameObservations(r); len(items) != 0 {
		t.Fatalf("FFmpeg SDK created application short-name noise: %+v", items)
	}
	if kept := suppressLibraryOnlyNativeLoaderInventory(candidates, r); len(kept) != 0 {
		t.Fatalf("FFmpeg SDK created app dropper inventory: %+v", kept)
	}
}
