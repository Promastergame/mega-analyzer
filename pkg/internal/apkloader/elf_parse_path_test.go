package apkloader

import "testing"

func TestIsAPKNativeLibraryPath(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"lib/arm64-v8a/libRMS.so", true},
		{"lib/armeabi-v7a/libfoo.so", true},
		{`C:\Users\79129\AppData\Local\Temp\apk_extract\lib\arm64-v8a\libRMS.so`, true},
		{"assets/lib/arm64-v8a/libfoo.so", true},
		{"libfoo.so", false},
		{"assets/data.unity3d", false},
		{"lib/arm64-v8a/libfoo.txt", false},
		{"library/arm64-v8a/libfoo.so", false},
	} {
		if got := isAPKNativeLibraryPath(tc.path); got != tc.want {
			t.Errorf("isAPKNativeLibraryPath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestEngineLibraryAntiDebugStringDemotion(t *testing.T) {
	probe := NativeFinding{ID: "str-/proc/self/status", Category: "anti-debug"}
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"lib/arm64-v8a/libunity.so", true},
		{"lib/arm64-v8a/libil2cpp.so", true},
		{`lib\arm64-v8a\libunity.so`, true},
		{"lib/arm64-v8a/libmodmenu.so", false},
		{"lib/arm64-v8a/libunityx.so", false},
	} {
		if got := isEngineLibraryAntiDebugString(probe, tc.path); got != tc.want {
			t.Errorf("engine anti-debug demotion(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
	other := NativeFinding{ID: "str-ptrace", Category: "anti-analysis"}
	if isEngineLibraryAntiDebugString(other, "lib/arm64-v8a/libunity.so") {
		t.Error("non-anti-debug categories must not demote")
	}
}
