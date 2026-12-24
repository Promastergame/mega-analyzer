package filter

import (
	"strings"
	"testing"
)

func TestWebViewBoundaryAndDesugaredJavaAreLibraryInventory(t *testing.T) {
	f := NewFilter()
	paths := []string{
		"smali/org/chromium/support_lib_boundary/FeatureFlagHolderBoundaryInterface.smali",
		"smali_classes3/org/chromium/support_lib_boundary/WebViewClientBoundaryInterface.smali",
		"classes4.dex!/smali/org/chromium/support_lib_boundary/WebViewProviderBoundaryInterface.smali",
		"recovered_code/payload.dex#code/org/chromium/support_lib_boundary/WebViewClientBoundaryInterface.smali",
		"smali/j$/util/Base64$Decoder.smali",
		"smali_classes2/j$/util/stream/Stream.smali",
		"classes2.dex!/j$/util/Base64$Decoder.smali",
		"assets/payload.bin (staged-stream-recovered)#code/j$/util/Base64$Decoder.smali",
	}
	// Class inventories provide dotted names; their source-path adapters
	// normalize Java package separators before calling the path classifier.
	for _, class := range []string{"org.chromium.support_lib_boundary.FeatureFlagHolderBoundaryInterface", "j$.util.Base64$Decoder"} {
		paths = append(paths, "smali/"+strings.ReplaceAll(class, ".", "/")+".smali")
	}
	for _, path := range paths {
		canonical := CanonicalSmaliPath(path)
		fast, ok := f.tryFastPath(canonical)
		if !ok || !fast.IsLibrary || fast.IsAppCode {
			t.Errorf("SDK escaped fast classification: %s: %+v", path, fast)
		}
		full := f.classifier.Classify(canonical)
		if !full.IsLibrary || full.IsAppCode {
			t.Errorf("SDK escaped full classification: %s: %+v", path, full)
		}
	}
	for _, path := range []string{
		"smali/org/chromium/support_lib_boundary_app/FeatureFlag.smali",
		"smali/org/chromium/custom/FeatureFlag.smali",
		"smali/j$custom/util/Base64$Decoder.smali",
		"smali/app/j$/Base64$Decoder.smali",
	} {
		if c := f.ClassifyForPipeline(path); c.IsLibrary || !c.IsAppCode {
			t.Errorf("app namespace suppressed by SDK prefix: %s: %+v", path, c)
		}
	}
}
