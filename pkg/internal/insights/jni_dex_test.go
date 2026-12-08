package insights

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
)

func TestJNIAnalyzesRawDEXWithoutManifest(t *testing.T) {
	source := `.class public Lapp/Bridge;
.super Ljava/lang/Object;
.method public static native process()V
.end method
.method public static load()V
.locals 1
const-string v0, "payload"
invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
return-void
.end method
`
	dex, _, err := apkloader.AssembleSmaliText("Bridge.smali", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "classes.dex"), dex, 0600); err != nil {
		t.Fatal(err)
	}
	report, err := AnalyzeJNI(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.NativeMethods) != 1 || len(report.LoadLibraries) != 1 || report.LoadLibraries[0].Library != "payload" {
		t.Fatalf("raw DEX JNI was lost: %+v", report)
	}
	if !strings.Contains(report.NativeMethods[0].File, "classes.dex!/smali/app/Bridge.smali") || report.NativeMethods[0].Line == 0 {
		t.Fatalf("missing DEX coordinates: %+v", report.NativeMethods)
	}
	graph := BuildGraph(dir, report, nil)
	if graph.Status != "complete" || graph.Summary.Edges < 2 {
		t.Fatalf("native declarations were hidden from graph: %+v", graph)
	}
	if err := os.WriteFile(filepath.Join(dir, "Bridge.smali"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	report, err = AnalyzeJNI(dir)
	if err != nil || len(report.NativeMethods) != 1 || len(report.LoadLibraries) != 1 {
		t.Fatalf("duplicate DEX/source declarations: %+v, %v", report, err)
	}
}
