package apkloader

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJScriptEngineSourceOnlyIntegration(t *testing.T) {
	engine := os.Getenv("OMNISEC_SCRIPT_TEST_ENGINE")
	if engine == "" {
		t.Skip("set OMNISEC_SCRIPT_TEST_ENGINE to the source-only Rust helper")
	}
	t.Setenv("OMNISEC_SCRIPT_ENGINE", engine)
	dir := t.TempDir()
	path := filepath.Join(dir, "source.js.txt")
	source := `var encoded="` + strings.Repeat("QUJD", 1<<18) + `";var shell=new ActiveXObject("W-S-c-r-i-p-t.S-h-e-l-l".split("-").join(""));stream.SaveToFile("unused",2);shell.Run("unused",0);`
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	a, err := ScanJScriptContext(context.Background(), path, out)
	if err != nil || a == nil {
		t.Fatalf("scan failed: %+v, %v", a, err)
	}
	if a.AnalysisScope != "source_only" || a.Status != "complete" || len(a.Artifacts) != 0 || a.StringsTotal == 0 || a.ScannedBytes != int64(len(source)) {
		t.Fatalf("unexpected source-only result: %+v", a)
	}
	entries, err := os.ReadDir(out)
	if err != nil || len(entries) != 1 || entries[0].Name() != "script_analysis.json" {
		t.Fatalf("source-only scan wrote unexpected files: %+v, %v", entries, err)
	}
}

func TestJScriptValidationEnforcesSourceOnly(t *testing.T) {
	source := []byte(`new ActiveXObject("WScript.Shell");`)
	digest := sha256.Sum256(source)
	valid := func() *JScriptAnalysis {
		return &JScriptAnalysis{SchemaVersion: 1, AnalysisScope: "source_only", Kind: "jscript", Status: "complete", SourceBytes: int64(len(source)), ScannedBytes: int64(len(source)), SourceSHA256: hex.EncodeToString(digest[:]), StringsTotal: 1, StringsScanned: 1}
	}
	if err := validateJScriptAnalysis(context.Background(), valid(), source); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*JScriptAnalysis)
	}{
		{"source mismatch", func(a *JScriptAnalysis) { a.SourceSHA256 = strings.Repeat("0", 64) }},
		{"embedded artifact", func(a *JScriptAnalysis) {
			a.Artifacts = []json.RawMessage{json.RawMessage(`{"path":"should-not-be-read.bin"}`)}
		}},
		{"missing scope", func(a *JScriptAnalysis) { a.AnalysisScope = "" }},
		{"broader scope", func(a *JScriptAnalysis) { a.AnalysisScope = "recursive" }},
		{"false complete", func(a *JScriptAnalysis) { a.ScannedBytes-- }},
		{"invalid counter", func(a *JScriptAnalysis) { a.StringsScanned++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := valid()
			tc.change(a)
			if err := validateJScriptAnalysis(context.Background(), a, source); err == nil {
				t.Fatal("invalid metadata accepted")
			}
		})
	}
}

func TestJScriptFallbackPreservesLateLiteralAndCancellation(t *testing.T) {
	source := []byte("/*" + strings.Repeat("padding", 1<<20) + "*/\nvar data='" + strings.Repeat("A", 5<<20) + "';var late='https://late.example.invalid/path';")
	a := fallbackJScript(context.Background(), source, "engine unavailable")
	if a.Status != "partial" || a.StringsTotal != 2 || a.StringsScanned != 2 || a.ScannedBytes != int64(len(source)) {
		t.Fatalf("lost coverage: %+v", a)
	}
	if len(a.Strings) != 1 || a.Strings[0].Value != "https://late.example.invalid/path" {
		t.Fatalf("lost late literal: %+v", a.Strings)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a = fallbackJScript(ctx, source, "engine unavailable")
	if a.ScannedBytes != 0 || a.Status != "partial" {
		t.Fatalf("canceled scan marked complete: %+v", a)
	}
}

func TestJScriptFallbackSkipsRegexQuotedText(t *testing.T) {
	source := []byte(`var regex=/"https:\/\/not-a-reference.invalid\/"/;var endpoint="https://source.example.invalid/";`)
	a := fallbackJScript(context.Background(), source, "engine unavailable")
	if a.StringsTotal != 1 || len(a.Strings) != 1 || a.Strings[0].Value != "https://source.example.invalid/" {
		t.Fatalf("regex internals treated as source literals: %+v", a.Strings)
	}
}

func TestJScriptFindingsKeepInventoryAndEvidenceDistinct(t *testing.T) {
	a := &JScriptAnalysis{Kind: "jscript", AnalysisScope: "source_only", Signals: []JScriptSignal{{ID: "wsh.save_file", Line: 4, Detail: "SaveToFile call"}, {ID: "wsh.run", Line: 5, Detail: "Run call"}}, Strings: []JScriptString{{Line: 2, Value: "https://static.example.invalid/path"}}}
	findings := JScriptFindings(a, "sample.js.txt")
	var endpoint, apiPattern bool
	for _, f := range findings {
		if strings.Contains(f.Reason, "Recovered") {
			t.Fatal("source-only scan reported a recovered file")
		}
		if strings.Contains(f.Reason, "URL reference") {
			endpoint = true
			if !strings.Contains(f.Reason, "runtime use unverified") {
				t.Fatal("URL promoted to runtime connection")
			}
		}
		if strings.Contains(f.Reason, "File-write and process-launch API references") {
			apiPattern = true
		}
	}
	if !endpoint || !apiPattern {
		t.Fatalf("missing report evidence: %+v", findings)
	}
	a.Signals = nil
	for _, f := range JScriptFindings(a, "sample.js.txt") {
		if strings.Contains(f.Reason, "File-write and process-launch API references") {
			t.Fatal("URL inventory alone promoted to API pattern")
		}
	}
}
