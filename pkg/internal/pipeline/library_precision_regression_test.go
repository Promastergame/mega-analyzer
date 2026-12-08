package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

func TestHSSLMSSignatureLibraryDoesNotLookLikeAPKVerification(t *testing.T) {
	result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{
		"recovered/j30.smali": {
			SmaliClass: &types.SmaliClass{Name: "j30", Methods: []types.SmaliMethod{
				{Name: "generateHSSKeyPair"},
				{Name: "verifySignature", Invokes: []types.Invoke{{Class: "q80", Method: "verifySignature"}}},
			}},
			Matches: []types.Match{
				{Categorized: types.Categorized{Category: types.CategorySignatureCheck}, Pattern: "Signature verification"},
				{Categorized: types.Categorized{Category: types.CategorySignatureCheck}, Pattern: "GET_SIGNATURES flag"},
			},
		},
	}}

	filterVendoredSigningLibraryNoise(result)
	matches := result.Files["recovered/j30.smali"].Matches
	if len(matches) != 1 || matches[0].Pattern != "GET_SIGNATURES flag" {
		t.Fatalf("only generic PQC verification noise should be removed: %+v", matches)
	}
}

func TestHSSLMSSignatureMathDoesNotHideAndroidPackageVerifier(t *testing.T) {
	class := &types.SmaliClass{Name: "j30", Methods: []types.SmaliMethod{
		{Name: "generateHSSKeyPair"},
		{Name: "verifySignature", Invokes: []types.Invoke{{Class: "android.content.pm.PackageManager", Method: "checkSignatures"}}},
	}}
	if !hasHSSLMSSignatureMath(class) || !hasAndroidPackageSignatureVerifier(class) {
		t.Fatal("fixture must contain both PQC math and an Android package-signature API")
	}
	result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{
		"recovered/j30.smali": {SmaliClass: class, Matches: []types.Match{{
			Categorized: types.Categorized{Category: types.CategorySignatureCheck}, Pattern: "Signature verification",
		}}},
	}}
	filterVendoredSigningLibraryNoise(result)
	if len(result.Files["recovered/j30.smali"].Matches) != 1 {
		t.Fatalf("Android package signature verifier was suppressed: %+v", result.Files["recovered/j30.smali"].Matches)
	}
}

func TestLibraryOnlySystemLoadLibraryDoesNotFireDropperInventory(t *testing.T) {
	results := []rules.RuleEvaluationResult{{RuleID: "dropper_native_payload", MatchedFile: "smali/com/bytedance/shadowhook/ShadowHook.smali"}, {RuleID: "unrelated"}}
	result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{
		"smali/com/bytedance/shadowhook/ShadowHook.smali": {
			IsLibrary: true,
			SmaliClass: &types.SmaliClass{Name: "com.bytedance.shadowhook.ShadowHook", Methods: []types.SmaliMethod{{
				Name: "load", Invokes: []types.Invoke{{Class: "java.lang.System", Method: "loadLibrary"}},
			}}},
		},
	}}
	got := suppressLibraryOnlyNativeLoaderInventory(results, result)
	if len(got) != 1 || got[0].RuleID != "unrelated" {
		t.Fatalf("library-only loader should not trigger the app dropper inventory: %+v", got)
	}
}

func TestAppOwnedSystemLoadLibraryRetainsDropperInventory(t *testing.T) {
	results := []rules.RuleEvaluationResult{{RuleID: "dropper_native_payload", MatchedFile: "smali/com/example/AppLoader.smali"}}
	result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{
		"smali/com/example/AppLoader.smali": {
			IsAppCode: true,
			SmaliClass: &types.SmaliClass{Name: "com.example.AppLoader", Methods: []types.SmaliMethod{{
				Name: "load", Invokes: []types.Invoke{{Class: "Ljava/lang/System;", Method: "loadLibrary"}},
			}}},
		},
	}}
	got := suppressLibraryOnlyNativeLoaderInventory(results, result)
	if len(got) != 1 || got[0].RuleID != "dropper_native_payload" {
		t.Fatalf("app-owned native loading observation was suppressed: %+v", got)
	}
}
