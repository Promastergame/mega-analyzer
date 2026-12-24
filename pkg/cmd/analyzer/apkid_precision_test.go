package main

import (
	"mega-analyzer/pkg/internal/apkid"
	"mega-analyzer/pkg/internal/types"
	"testing"
)

func TestAntiVMNeedsAppOwnedBuildAndEmulatorMarker(t *testing.T) {
	file := &types.FileAnalysis{IsAppCode: true, SmaliClass: &types.SmaliClass{Methods: []types.SmaliMethod{{Body: []string{"sget-object v0, Landroid/os/Build;->FINGERPRINT:Ljava/lang/String;"}}}}}
	result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{"a": file}}
	if got := apkidOwnedIndicatorSeverity(apkid.CategoryAntiVM, result); got != types.SeverityInfo {
		t.Fatal("Build field alone must remain inventory", got)
	}
	file.SmaliClass.Methods[0].StringConsts = []types.StringConstant{{Value: "sdk_gphone"}}
	if got := apkidOwnedIndicatorSeverity(apkid.CategoryAntiVM, result); got != types.SeverityMedium {
		t.Fatal("explicit app emulator check missing", got)
	}
	file.IsLibrary = true
	if got := apkidOwnedIndicatorSeverity(apkid.CategoryAntiVM, result); got != types.SeverityInfo {
		t.Fatal("library field/marker must remain inventory", got)
	}
}

func TestAPKiDLoaderAttributionAndR8Inventory(t *testing.T) {
	loader := &types.FileAnalysis{IsAppCode: true, SmaliClass: &types.SmaliClass{
		Name: "Lapp/Loader;", Methods: []types.SmaliMethod{{Invokes: []types.Invoke{{Class: "Ldalvik/system/PathClassLoader;", Method: "<init>"}}}},
	}}
	result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{"smali_classes55/app/Loader.smali": loader}}
	m := apkid.Match{ID: "manipulator.path_class_loader", Category: apkid.CategoryManipulator, File: "classes55.dex"}
	if severity, _ := apkidMatchIndicator(m, result); severity != types.SeverityMedium {
		t.Fatal("matched app loader should remain a capability", severity)
	}
	m.File = "classes56.dex"
	if severity, _ := apkidMatchIndicator(m, result); severity != types.SeverityInfo {
		t.Fatal("another DEX must not corroborate this signature", severity)
	}
	m.File = "classes55.dex"
	loader.IsLibrary = true
	if severity, reason := apkidMatchIndicator(m, result); severity != types.SeverityInfo || reason == "" {
		t.Fatal("SDK loading requires explained inventory", severity, reason)
	}
	// Unity crash-handler strings inside the engine library are not
	// attributed app anti-debug behavior.
	m = apkid.Match{ID: "anti_debug.tracerpid", Category: apkid.CategoryAntiDebug, File: "lib/arm64-v8a/libunity.so"}
	if severity, reason := apkidMatchIndicator(m, result); severity != types.SeverityInfo || reason == "" {
		t.Fatal("libunity anti-debug fingerprint must be explained inventory", severity, reason)
	}
	m.File = "lib/arm64-v8a/libil2cpp.so"
	if severity, _ := apkidMatchIndicator(m, result); severity != types.SeverityInfo {
		t.Fatal("libil2cpp anti-debug fingerprint must be inventory", severity)
	}
	m.File = "classes.dex"
	if severity, _ := apkidMatchIndicator(m, result); severity != types.SeverityMedium {
		t.Fatal("dex anti-debug fingerprint keeps medium severity", severity)
	}

	m = apkid.Match{ID: "obfuscator.r8_optimizing", Category: apkid.CategoryObfuscator}
	if severity, reason := apkidMatchIndicator(m, nil); severity != types.SeverityInfo || reason == "" {
		t.Fatal("R8 must be build inventory", severity, reason)
	}
}
