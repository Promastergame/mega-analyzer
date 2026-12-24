package apkloader

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regression: a plain RPG Maker plugin with heavy Japanese comments is
// valid JavaScript, not an unknown binary and not a React Native bundle.
// Its code URL is inventory; the URL that only exists inside a comment is
// not reported at all.
func TestPlainJSWithUTF8CommentsNotUnknownBinary(t *testing.T) {
	dir := t.TempDir()
	pluginDir := filepath.Join(dir, "assets", "www", "js", "plugins")
	if err := os.MkdirAll(pluginDir, 0755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	// Japanese comments dominate the byte count: an ASCII-only printable
	// test used to push this file below the text threshold.
	for i := 0; i < 40; i++ {
		b.WriteString("// これはプラグインの説明です。戦闘ログの表示を拡張します。\n")
	}
	b.WriteString("/* See https://comment-only.example.org/docs for details. */\n")
	b.WriteString("var apiUrl = \"https://api.realgame.net/v1/save\";\n")
	b.WriteString("function saveGame() { return fetch(apiUrl); }\n")
	// A www.example.com placeholder inside a string must not be an endpoint.
	b.WriteString("var docs = \"https://www.example.com/help\";\n")
	path := filepath.Join(pluginDir, "TestPlugin.js")
	if err := os.WriteFile(path, []byte(b.String()), 0644); err != nil {
		t.Fatal(err)
	}

	if got := classifyBundle([]byte(b.String())); got != bundleJS {
		t.Fatalf("UTF-8 plugin classified as %v, want bundleJS", got)
	}

	result, err := ScanHermesContext(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range result.Files {
		if f.Kind == "unknown_binary" || f.Status == "unsupported" {
			t.Fatalf("plain JS fell into unknown_binary: %+v", f)
		}
	}
	foundAPI := false
	for _, f := range result.Findings {
		if strings.Contains(f.Reason, "React Native") || strings.Contains(f.Reason, "Binary Bundle") {
			t.Fatalf("plain JS mislabeled: %q", f.Reason)
		}
		if strings.Contains(f.Reason, "comment-only.example.org") || strings.Contains(f.Reason, "www.example.com") {
			t.Fatalf("comment/placeholder URL became a bundle finding: %q", f.Reason)
		}
		if strings.Contains(f.Reason, "https://api.realgame.net/v1/save") {
			foundAPI = true
			if !strings.Contains(f.Reason, "[JavaScript Bundle]") {
				t.Errorf("plain JS endpoint not labeled JavaScript Bundle: %q", f.Reason)
			}
			for _, stage := range f.Stages {
				if stage == "hermes" {
					t.Errorf("plain JS finding carries hermes stage: %q stages=%v", f.Reason, f.Stages)
				}
			}
		}
	}
	if !foundAPI {
		t.Fatalf("code URL lost after comment stripping: %+v", result.Findings)
	}
}

// Regression: Cordova's stock cordova.js is plain JavaScript — no React
// Native label, no hermes stage.
func TestCordovaPlainJSNotReactNative(t *testing.T) {
	dir := t.TempDir()
	js := `
var cordova = require('cordova');
function exec(win, fail, service, action, args) { return service; }
var endpoint = "https://cordova.internal/api";
`
	if err := os.WriteFile(filepath.Join(dir, "cordova.js"), []byte(js), 0644); err != nil {
		t.Fatal(err)
	}
	findings, err := ScanHermes(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if strings.Contains(f.Reason, "React Native") {
			t.Fatalf("cordova.js labeled React Native: %q", f.Reason)
		}
		for _, stage := range f.Stages {
			if stage == "hermes" {
				t.Fatalf("cordova.js finding has hermes stage: %q %v", f.Reason, f.Stages)
			}
		}
	}
}
