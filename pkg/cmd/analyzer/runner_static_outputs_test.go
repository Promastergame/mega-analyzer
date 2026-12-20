package main

import (
	"bytes"
	"context"
	"encoding/json"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
)

func staticTestApp(opts *CLIOptions) *App {
	return &App{opts: opts, output: NewOutputWithWriter(NoColorTheme(), false, &bytes.Buffer{})}
}
func TestStaticBundleOutputsPersistAndDoNotPatchOriginal(t *testing.T) {
	input := filepath.Join(testutil.TempDir(t), "test.js")
	data := []byte(`const endpoint = "https://api.example.com"; function test(){ return true; }`)
	os.WriteFile(input, data, 0600)
	app := staticTestApp(&CLIOptions{Target: input, BundleExport: true, BundlePatches: true})
	target, err := app.prepareBundle(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(target)
	out := testutil.TempDir(t)
	if err := app.runStaticOutputs(context.Background(), target, out); err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(out, "static_outputs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stages []staticOutputStage
	if err = json.Unmarshal(manifest, &stages); err != nil || len(stages) != 2 {
		t.Fatalf("%s %v", manifest, err)
	}
	if _, err = os.Stat(filepath.Join(out, "bundles/test.js.export/original.js")); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(out, "bundle_patches/test.js.report/jspatch.json")); err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(input)
	if !bytes.Equal(original, data) {
		t.Fatal("input modified")
	}
	os.RemoveAll(target)
	if _, err = os.Stat(filepath.Join(out, "bundles/test.js.export/original.js")); err != nil {
		t.Fatal("result lost with upload cleanup")
	}
	if len(app.bundleFindings) == 0 {
		t.Fatal("standalone bundle findings missing")
	}
}
func TestStaticSaveDecodedDEXIncludesSmali(t *testing.T) {
	dex, _, err := apkloader.AssembleSmaliText("Value.smali", `.class public Lexample/Value;
.super Ljava/lang/Object;
.method public static value()I
    .registers 1
    const/4 v0, 7
    return v0
.end method
`, 0)
	if err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(testutil.TempDir(t), "classes.dex")
	os.WriteFile(input, dex, 0600)
	app := staticTestApp(&CLIOptions{Target: input, SaveDecoded: true, Standalone: true, DexBackend: "native", JavaView: true})
	out := testutil.TempDir(t)
	if err := app.runStaticOutputs(context.Background(), testutil.TempDir(t), out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "decoded/smali/example/Value.smali")); err != nil {
		t.Fatal(err)
	}
	foundJava := false
	filepath.WalkDir(filepath.Join(out, "decoded"), func(p string, e os.DirEntry, err error) error {
		if filepath.Ext(p) == ".java" {
			foundJava = true
		}
		return nil
	})
	if !foundJava {
		t.Fatal("Java pseudocode not written")
	}
}
func TestStaticDecodeFailureStillHasManifest(t *testing.T) {
	app := staticTestApp(&CLIOptions{Target: filepath.Join(testutil.TempDir(t), "missing.apk"), SaveDecoded: true})
	out := testutil.TempDir(t)
	if err := app.runStaticOutputs(context.Background(), testutil.TempDir(t), out); err == nil {
		t.Fatal("decode failure hidden")
	}
	data, err := os.ReadFile(filepath.Join(out, "static_outputs.json"))
	if err != nil || !bytes.Contains(data, []byte(`"failed"`)) {
		t.Fatalf("failure manifest: %s %v", data, err)
	}
}
func TestStaticOutputFlagsParse(t *testing.T) {
	opts, err := NewCLIParser().Parse([]string{"-t", "test.apk", "-bundle-export", "-bundle-patches", "-save-decoded", "-java-view"})
	if err != nil || !opts.BundleExport || !opts.BundlePatches || !opts.SaveDecoded || !opts.JavaView {
		t.Fatalf("flags: %+v %v", opts, err)
	}
}

func TestStaticBundlePatchesSkipUnity(t *testing.T) {
	input := filepath.Join(testutil.TempDir(t), "game.bundle")
	os.WriteFile(input, []byte("UnityFS\x00binary data"), 0600)
	app := staticTestApp(&CLIOptions{Target: input, BundlePatches: true})
	target, err := app.prepareBundle(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(target)
	out := testutil.TempDir(t)
	if err := app.runStaticOutputs(context.Background(), target, out); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(out, "static_outputs.json"))
	if !bytes.Contains(data, []byte(`"unsupported"`)) {
		t.Fatalf("binary patching not skipped: %s", data)
	}
	if _, err := os.Stat(filepath.Join(out, "bundle_patches")); !os.IsNotExist(err) {
		t.Fatal("binary asset text-patched")
	}
}

func TestStandaloneJScriptTextSuffixRequiresContent(t *testing.T) {
	dir := testutil.TempDir(t)
	for _, tc := range []struct {
		name string
		data []byte
		want bool
	}{
		{"sample.js.txt", []byte(`WScript.CreateObject("WScript.Shell");`), true},
		{"sample.txt", []byte(`new ActiveXObject("WScript.Shell");`), true},
		{"notes.txt", []byte(`var docs='WScript.Run("cmd")';`), false},
		{"plain.js.txt", []byte(`const value="ordinary JavaScript";`), false},
		{"binary.txt", []byte("UnityFS\x00WScript.CreateObject('WScript.Shell');"), false},
	} {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, tc.data, 0600); err != nil {
			t.Fatal(err)
		}
		if got := isStandaloneBundle(path); got != tc.want {
			t.Errorf("%s standalone=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// JS text under an unrelated extension is sniffed by content; .txt keeps
// its inert WSH-only handling (plain.js.txt stays false, see above).
func TestStandaloneBundleSniffsJSUnderArbitraryName(t *testing.T) {
	dir := testutil.TempDir(t)
	for _, tc := range []struct {
		name string
		data []byte
		want bool
	}{
		{"payload.dat", []byte("const answer = 42;\nfunction go(){ return require('x'); }"), true},
		{"payload", []byte("__BUNDLE_START_TIME__ = 1;\n__d(function(){ return 1; });"), true},
		{"notes.dat", []byte("just some meeting notes\nwithout code tokens here"), false},
		{"archive.dat", []byte{'P', 'K', 0x03, 0x04, 0, 1, 2, 3, 4, 5}, false},
	} {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, tc.data, 0600); err != nil {
			t.Fatal(err)
		}
		if got := isStandaloneBundle(path); got != tc.want {
			t.Errorf("%s standalone=%v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestStaticJScriptPreparationAndPatchesStayInert(t *testing.T) {
	t.Setenv("OMNISEC_SCRIPT_ENGINE", filepath.Join(testutil.TempDir(t), "absent-engine.exe"))
	for _, name := range []string{"sample.js", "sample.txt", "sample.js.txt"} {
		t.Run(name, func(t *testing.T) {
			input := filepath.Join(testutil.TempDir(t), name)
			data := []byte(`var shell=new ActiveXObject("WScript.Shell");shell.Run("stage.exe",0);`)
			if err := os.WriteFile(input, data, 0600); err != nil {
				t.Fatal(err)
			}
			app := staticTestApp(&CLIOptions{Target: input, BundlePatches: true})
			target, err := app.prepareBundle(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(target)
			entries, err := os.ReadDir(target)
			if err != nil || len(entries) != 1 || !strings.HasSuffix(entries[0].Name(), ".js.txt") {
				t.Fatalf("temporary source is executable or absent: %v %v", entries, err)
			}
			if app.bundleScan == nil || len(app.bundleScan.Files) != 1 || app.bundleScan.Files[0].Kind != "wsh_jscript" || app.bundleScan.Files[0].ScannedStrings == 0 {
				t.Fatalf("inert source missed by discovery: %+v", app.bundleScan)
			}
			out := testutil.TempDir(t)
			if err := app.runStaticOutputs(context.Background(), target, out); err != nil {
				t.Fatal(err)
			}
			if len(app.staticOutputs) != 1 || app.staticOutputs[0].Status != "scan_only" {
				t.Fatalf("WSH entered patching path: %+v", app.staticOutputs)
			}
			if _, err := os.Stat(filepath.Join(out, "bundle_patches")); !os.IsNotExist(err) {
				t.Fatal("WSH patch output generated")
			}
			original, err := os.ReadFile(input)
			if err != nil || !bytes.Equal(original, data) {
				t.Fatalf("input changed during preparation: %v", err)
			}
		})
	}
}
