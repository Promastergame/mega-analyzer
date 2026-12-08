package filter

import "testing"

func TestMediaAdvertisingAndSerializationSDKsRemainLibraries(t *testing.T) {
	f := NewFilter()
	for _, path := range []string{
		"smali_classes4/com/google/ads/interactivemedia/v3/internal/zzoo.smali",
		"com/google/ads/interactivemedia/v3/internal/zziv.smali",
		"recovered_code/payload.dex#code/com/google/ads/interactivemedia/v3/internal/zzki.smali",
		"smali/com/google/android/exoplayer2/MediaMetadata.smali",
		"smali/com/thoughtworks/xstream/io/xml/DomWriter.smali",
		"smali/io/github/xstream/mxparser/MXParser.smali",
		"smali/com/sensorsdata/analytics/android/sdk/SignUpH5UserIdentityAPI.smali",
		"smali_classes2/androidx/browser/customtabs/CustomTabsIntent$Builder.smali",
	} {
		canonical := CanonicalSmaliPath(path)
		if got := f.ClassifyForPipeline(canonical); !got.IsLibrary || got.IsAppCode {
			t.Errorf("SDK attributed as app code: %s: %+v", path, got)
		}
		// High-value names use the full classifier rather than the fast path.
		if got := f.classifier.Classify(canonical); !got.IsLibrary || got.IsAppCode {
			t.Errorf("full classifier disagrees on SDK: %s: %+v", path, got)
		}
	}
	for _, path := range []string{"smali/com/google/ads/interactivemediaevil/Loader.smali", "smali/com/thoughtworks/xstreamer/Loader.smali", "smali/app/RootSilentInstaller.smali"} {
		if f.ClassifyForPipeline(path).IsLibrary {
			t.Errorf("unrelated app namespace classified as SDK: %s", path)
		}
	}
}
