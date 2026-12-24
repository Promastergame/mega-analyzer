package apkloader

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJScriptRoutingAfterBloatAndHugeLiteral(t *testing.T) {
	prologue := "/*" + strings.Repeat("padding ", 9000) + "*/\n"
	source := []byte(prologue + `var payload="` + strings.Repeat("A", 5<<20) + `";var shell=new ActiveXObject("W-S-c-r-i-p-t.S-h-e-l-l".split("-").join(""));shell.Run("loader.exe",0);`)
	if got := classifyBundle(source); got != bundleJScript {
		t.Fatalf("multi-megabyte JScript source routed to %v", got)
	}
	if !IsWSHJScript(source) || IsJavaScriptBundle(source) {
		t.Fatal("WSH source must stay out of generic JS rewrite paths")
	}
}

func TestJScriptRoutingUsesCodeTokens(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want bundleKind
	}{
		{"comment", []byte(`/* ActiveXObject("WScript.Shell"); */ const x = "safe";`), bundleJS},
		{"quoted_example", []byte(`var docs='new ActiveXObject("WScript.Shell");';`), bundleJS},
		{"escaped_quote", []byte(`var docs="quote\" WScript.Run(thing)";`), bundleJS},
		{"unterminated_comment", []byte(`/* WScript.Run("cmd");`), bundleUnknown},
		{"wscript", []byte(`WScript /* gap */ .CreateObject("WScript.Shell");`), bundleJScript},
		{"xml_stream", []byte(`stream.Write(node.nodeTypedValue);stream.SaveToFile("stage.bin",2);`), bundleJScript},
		{"identifier_prefix", []byte(`var NotActiveXObject = function(){}; NotActiveXObject("docs");`), bundleJS},
		{"regex", []byte(`var rx=/ActiveXObject()/;`), bundleJS},
		{"regex_character_class", []byte(`var rx=/[\/]WScript.Run\("cmd"\)/gi;`), bundleJS},
		{"regex_return", []byte(`function f(){return /ActiveXObject()/;}`), bundleJS},
		{"regex_array", []byte(`var patterns=[/WScript.Run\("cmd"\)/];`), bundleJS},
		{"regex_unterminated", []byte(`var rx=/ActiveXObject() WScript.Run("cmd");`), bundleJS},
		{"division_call", []byte(`var ratio=count/ActiveXObject("WScript.Shell");`), bundleJScript},
		{"long_plain_prologue", []byte("/*" + strings.Repeat("-", 8192) + "*/\nconst endpoint='https://example.invalid';"), bundleJS},
		{"hermes", append(append([]byte{}, HermesMagicLE...), []byte(`WScript.Run("cmd");`)...), bundleHermes},
		{"unity", []byte("UnityFS\x00WScript.Run('cmd');"), bundleUnity},
		{"opaque", append(bytes.Repeat([]byte{0, 255}, 100), []byte(`WScript.Run("cmd");`)...), bundleUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyBundle(tc.data); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPlainJavaScriptCoverageCountsScannedStrings(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "plain.js")
	if err := os.WriteFile(input, []byte(`const endpoint="https://example.invalid/v1";var greeting="hello";`), 0600); err != nil {
		t.Fatal(err)
	}
	scan, err := ScanHermesContext(context.Background(), dir)
	if err != nil || len(scan.Files) != 1 {
		t.Fatalf("scan=%+v err=%v", scan, err)
	}
	coverage := scan.Files[0]
	if coverage.Kind != "javascript" || coverage.Status != "complete" || coverage.TotalStrings == 0 || coverage.ScannedStrings != coverage.TotalStrings {
		t.Fatalf("ordinary JS coverage is incomplete: %+v", coverage)
	}
	export, err := ExportBundle(context.Background(), input, t.TempDir())
	if err != nil || export.TotalStrings == 0 || export.ScannedStrings != export.TotalStrings {
		t.Fatalf("ordinary JS export coverage=%+v err=%v", export, err)
	}
}

func TestJScriptMissingEngineStillScansAndExportsInertEvidence(t *testing.T) {
	t.Setenv("OMNISEC_SCRIPT_ENGINE", filepath.Join(t.TempDir(), "absent-script-engine.exe"))
	dir := t.TempDir()
	input := filepath.Join(dir, "dropper.js.txt")
	source := []byte("/*" + strings.Repeat("padding", 2000) + "*/\n" + `var shell=new ActiveXObject("WScript.Shell");shell.Run("stage.exe",0);`)
	if err := os.WriteFile(input, source, 0600); err != nil {
		t.Fatal(err)
	}
	scan, err := ScanHermesContext(context.Background(), dir)
	if err != nil || len(scan.Files) != 1 {
		t.Fatalf("scan=%+v err=%v", scan, err)
	}
	coverage := scan.Files[0]
	if scan.Status != "partial" || coverage.Kind != "wsh_jscript" || coverage.Mode != "source_only" || coverage.Status != "partial" || coverage.TotalStrings == 0 || coverage.ScannedStrings == 0 || len(coverage.Diagnostics) == 0 {
		t.Fatalf("missing-engine fallback lost evidence or coverage: %+v", scan)
	}
	out := t.TempDir()
	export, err := ExportBundle(context.Background(), input, out)
	if err != nil || export.Kind != "wsh_jscript" || export.Mode != "source_only" || export.Status != "partial" || export.ScannedStrings == 0 {
		t.Fatalf("fallback export coverage=%+v err=%v", export, err)
	}
	preserved, err := os.ReadFile(filepath.Join(out, "original.js.txt"))
	if err != nil || !bytes.Equal(preserved, source) {
		t.Fatalf("original evidence not preserved: %v", err)
	}
	for _, name := range []string{"original.bundle", "original.js", "deobfuscated.js", "patched.js"} {
		if _, err := os.Stat(filepath.Join(out, name)); !os.IsNotExist(err) {
			t.Fatalf("WSH export generated runnable %s: %v", name, err)
		}
	}
	for _, name := range []string{"script_analysis.json", "coverage.json"} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Fatalf("missing persisted %s: %v", name, err)
		}
	}
	entries, err := os.ReadDir(out)
	if err != nil || len(entries) != 3 {
		t.Fatalf("source-only export contains unexpected files: %v %v", entries, err)
	}
}

func TestInertScriptDiscoveryRequiresWSHSource(t *testing.T) {
	t.Setenv("OMNISEC_SCRIPT_ENGINE", filepath.Join(t.TempDir(), "absent-engine.exe"))
	dir := t.TempDir()
	for name, data := range map[string][]byte{
		"sample.js.txt": []byte(`WScript.CreateObject("WScript.Shell");`),
		"notes.js.txt":  []byte(`/* WScript.CreateObject("WScript.Shell"); */`),
		"plain.js.txt":  []byte(`var greeting="hello";`),
		"image.js.txt":  []byte("UnityFS\x00WScript.CreateObject('WScript.Shell');"),
		"notes.txt":     []byte(`WScript.CreateObject("WScript.Shell");`),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	scan, err := ScanHermesContext(context.Background(), dir)
	if err != nil || len(scan.Files) != 1 || scan.Files[0].Path != "sample.js.txt" || scan.Files[0].Kind != "wsh_jscript" {
		t.Fatalf("inert discovery scanned non-WSH content: %+v %v", scan, err)
	}
}
