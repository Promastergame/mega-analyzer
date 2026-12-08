package filter

import "testing"

func TestFFmpegKitRemainsSDKInOuterAndRecoveredCode(t *testing.T) {
	f := NewFilter()
	for _, path := range []string{
		"smali/com/arthenica/ffmpegkit/b.smali",
		"smali_classes17/com/arthenica/mobileffmpeg/Config.smali",
		"recovered_code/hash.dex#code/com/arthenica/ffmpegkit/b.smali",
		"classes3.dex!/com/arthenica/ffmpegkit/FFmpegKitConfig.smali",
	} {
		canonical := CanonicalSmaliPath(path)
		fast := f.ClassifyForPipeline(canonical)
		full := f.classifier.Classify(canonical)
		if !fast.IsLibrary || fast.IsAppCode || !full.IsLibrary || full.IsAppCode {
			t.Errorf("FFmpeg SDK classified as application: %s: fast=%+v full=%+v", path, fast, full)
		}
	}
	for _, path := range []string{"smali/com/arthenicaevil/Loader.smali", "smali/app/arthenica/Loader.smali"} {
		if got := f.ClassifyForPipeline(path); got.IsLibrary {
			t.Errorf("unrelated namespace suppressed: %s: %+v", path, got)
		}
	}
}
