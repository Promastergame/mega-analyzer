package pipeline

import (
	"context"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestWebViewBoundaryAndDesugaredLibraryMatchesDoNotBecomeAppFindings(t *testing.T) {
	p, err := NewPipeline(leanPipelineConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	p.result = types.NewAnalysisResult("")
	for _, tc := range []struct {
		path, class, body string
		library           bool
	}{
		{"smali_classes3/org/chromium/support_lib_boundary/WebViewClientBoundaryInterface.smali", "Lorg/chromium/support_lib_boundary/WebViewClientBoundaryInterface;", "const-string v0, \"FeatureFlag\"\ninvoke-virtual {p0}, Lfixture/FeatureFlag;->showInterstitial()V\ninvoke-virtual {p0}, Lfixture/WebView;->shouldOverrideUrlLoading()Z", true},
		{"recovered_code/payload.dex#code/j$/util/Base64$Decoder.smali", "Lj$/util/Base64$Decoder;", "const-string v0, \"FeatureFlag\"\ninvoke-virtual {p0,v0}, Lj$/util/Base64$Decoder;->decode(Ljava/lang/String;)[B", true},
		{"smali/app/FeatureFlag.smali", "Lapp/FeatureFlag;", "const-string v0, \"FeatureFlag\"\ninvoke-virtual {p0}, Lfixture/FeatureFlag;->showInterstitial()V", false},
		{"smali/app/Decoder.smali", "Lapp/Decoder;", "const-string v0, \"FeatureFlag\"\ninvoke-virtual {p0,v0}, Lj$/util/Base64$Decoder;->decode(Ljava/lang/String;)[B", false},
	} {
		data := []byte(".class public " + tc.class + "\n.super Ljava/lang/Object;\n.method public run()V\n.locals 1\n" + tc.body + "\nreturn-void\n.end method")
		file := p.processContent(context.Background(), FileJob{Path: tc.path, RelPath: tc.path, Type: types.FileTypeSmali, Size: int64(len(data))}, data)
		if file == nil || file.IsLibrary != tc.library || file.IsAppCode == tc.library {
			t.Fatalf("incorrect ownership for %s: %+v", tc.path, file)
		}
		if len(file.Matches) == 0 {
			t.Fatalf("fixture must exercise legacy matches before the findings gate: %s", tc.path)
		}
		p.result.Files[tc.path] = file
	}
	p.buildTypedFindings()
	for path, file := range p.result.Files {
		found := false
		for _, item := range p.result.Findings {
			for _, loc := range item.Locations {
				found = found || loc.File == path
			}
		}
		if found == file.IsLibrary {
			t.Errorf("legacy finding ownership gate failed for %s: library=%v, finding=%v", path, file.IsLibrary, found)
		}
	}
}
