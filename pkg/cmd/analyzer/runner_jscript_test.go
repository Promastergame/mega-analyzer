package main

import (
	"context"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/config"
)

func TestSourceOnlyJScriptBypassesGeneralPipeline(t *testing.T) {
	t.Setenv("OMNISEC_SCRIPT_ENGINE", filepath.Join(testutil.TempDir(t), "absent-engine.exe"))
	input := filepath.Join(testutil.TempDir(t), "source.js.txt")
	source := []byte(`var shell=new ActiveXObject("WScript.Shell");shell.Run("example",0);`)
	if err := os.WriteFile(input, source, 0600); err != nil {
		t.Fatal(err)
	}
	app := staticTestApp(&CLIOptions{Target: input, Profile: ProfileBalanced})
	prepared, err := app.prepareBundle(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(prepared)
	// A target that does not exist proves no generic directory discovery or
	// container analysis is attempted after the source scan has completed.
	target := filepath.Join(testutil.TempDir(t), "not-a-directory")
	result, elapsed, err := app.runAnalysis(context.Background(), config.DefaultConfig(), target)
	if err != nil || result == nil || elapsed != 0 || len(result.Files) != 0 || result.CodeRecovery != nil || result.GNNDiagnostics != nil || result.Stats.TotalFiles != 0 {
		t.Fatalf("source-only analysis entered generic pipeline: result=%+v elapsed=%s err=%v", result, elapsed, err)
	}
	if result.Run == nil || result.Run.CoreSettings["analysis_scope"] != "source_only" || result.Run.CoreSettings["pipeline_enabled"] != false || result.Run.CoreSettings["embedded_file_analysis"] != false {
		t.Fatalf("source scope missing: %+v", result.Run)
	}
	result.ArtifactFindings = append(result.ArtifactFindings, app.bundleFindings...)
	app.finalizeBundleSummary(result, elapsed, 2*time.Second)
	app.finalizeRunIdentity(result)
	if result.BundleAnalysis == nil || result.BundleAnalysis.StringsScanned == 0 || result.BundleAnalysis.PipelineSeconds != 0 || len(result.ArtifactFindings) == 0 || result.Run.ArtifactSHA256 == "" || result.Run.Identity["target"] != "source.js.txt" {
		t.Fatalf("source result lost findings, coverage or identity: %+v %+v", result.BundleAnalysis, result.Run)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := app.runAnalysis(ctx, config.DefaultConfig(), target); err != context.Canceled {
		t.Fatalf("source-only analysis ignored cancellation: %v", err)
	}
	app.opts.SaveDecoded = true
	out := testutil.TempDir(t)
	if err := app.runStaticOutputs(context.Background(), target, out); err != nil || len(app.staticOutputs) != 1 || app.staticOutputs[0].Status != "scan_only" {
		t.Fatalf("source-only scope entered APK decoder: %+v %v", app.staticOutputs, err)
	}
	if _, err := os.Stat(filepath.Join(out, "decoded")); !os.IsNotExist(err) {
		t.Fatal("source-only scope generated decoded container output")
	}
}

func TestSourceOnlyJScriptGuardDoesNotAffectOtherScopes(t *testing.T) {
	for _, files := range [][]apkloader.BundleFileAnalysis{
		nil,
		{{Kind: "javascript"}},
		{{Kind: "hermes_bytecode"}},
		{{Kind: "wsh_jscript"}, {Kind: "javascript"}},
	} {
		app := &App{bundleScan: &apkloader.BundleScanResult{Files: files}}
		if app.isSourceOnlyJScript() {
			t.Fatalf("scope guard accepted unrelated input: %+v", files)
		}
	}
	if (&App{}).isSourceOnlyJScript() {
		t.Fatal("directory analysis became source-only")
	}
}
