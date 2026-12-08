package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestQihooBrowserDoesNotIdentifyJiagu(t *testing.T) {
	for _, tc := range []struct {
		content string
		want    bool
	}{
		{"com.opera.browser\x00com.qihoo.browser\x00com.brave.browser", false},
		{"libjiagu_a64.so", true},
		{"Lcom/qihoo/util/StubApp;", true},
	} {
		ctx := createDetectorCtx("lib/arm64-v8a/liblocal-service.so", []byte(tc.content), types.FileTypeNative)
		analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(tc.content)))
		NewObfuscationDetector().Detect(ctx, analysis)
		if hasMatchCategory(analysis.Matches, types.CategoryPacker) != tc.want {
			t.Errorf("%q: unexpected packer attribution: %+v", tc.content, analysis.Matches)
		}
	}
}
