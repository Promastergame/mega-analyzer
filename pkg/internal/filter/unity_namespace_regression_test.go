package filter

import "testing"

func TestUnityNamespaceRemainsLibraryAcrossMultidexAndSDKSubpackages(t *testing.T) {
	f := NewFilter()
	for _, path := range []string{
		"smali/com/unity3d/Unsafe.smali",
		"smali/com/unity3d/ads/core/domain/billing/StoreBilling.smali",
		"smali_classes3/com/unity3d/scar/Adapter.smali",
		"com/unity3d/services/ads/AndroidDynamicDeviceInfoDataSource.smali",
	} {
		if f.IsAppCode(path) || !f.ClassifyForPipeline(path).IsLibrary {
			t.Errorf("SDK class was attributed to application code: %s", path)
		}
	}
}
