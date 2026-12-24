package main

import (
	"fmt"
	"io"
	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/testutil"
	"mega-analyzer/pkg/internal/types"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSASTSharedDEXBusWorksWithoutManifest(t *testing.T) {
	target, output := testutil.TempDir(t), testutil.TempDir(t)
	data, _, err := apkloader.AssembleSmaliText("Probe.smali", `.class public Lapp/Probe;
.super Ljava/lang/Object;
.method public static run(Landroid/content/Context;)V
.locals 1
const-string v0, "account"
invoke-virtual {p0, v0}, Landroid/content/Context;->getSystemService(Ljava/lang/String;)Ljava/lang/Object;
return-void
.end method
`, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "classes.dex"), data, 0600); err != nil {
		t.Fatal(err)
	}
	app := NewApp()
	app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
	app.opts = &CLIOptions{EnableSASTRules: true, EnableTrackers: true}
	result := types.NewAnalysisResult(target)
	app.runMobSFModules(result, target, output)
	report, err := os.ReadFile(filepath.Join(output, "mobsf", "SAST_RULES.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(report), "api_get_system_service") {
		t.Fatalf("API inventory disappeared without manifest: %s", report)
	}
	found := false
	for _, finding := range result.ArtifactFindings {
		for _, stage := range finding.Stages {
			found = found || stage == "module: sast_rules"
		}
	}
	if !found {
		t.Fatalf("module status missing from global report: %+v", result.ArtifactFindings)
	}
}

func TestSASTLiteralEvidenceInGlobalFindings(t *testing.T) {
	target, output := testutil.TempDir(t), testutil.TempDir(t)
	file := filepath.Join(target, "res", "values", "strings.xml")
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	const value = "https://project-example.firebaseio.com"
	const title = "Firebase Realtime Database URL exposed"
	if err := os.WriteFile(file, []byte(`<resources><string name="firebase_database_url">`+value+`</string></resources>`), 0600); err != nil {
		t.Fatal(err)
	}
	app := NewApp()
	app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
	app.opts = &CLIOptions{EnableSASTRules: true}
	result := types.NewAnalysisResult(target)
	app.runMobSFModules(result, target, output)
	for _, artifact := range result.ArtifactFindings {
		if artifact.Title != title {
			continue
		}
		if artifact.Reason != "[secret_firebase_db_url] "+title || artifact.Line != 1 || len(artifact.Evidence) != 2 ||
			artifact.Evidence[0].Snippet != value || !strings.Contains(artifact.Evidence[1].Snippet, "</string>") {
			t.Fatalf("wrong finding evidence: %+v", artifact)
		}
		return
	}
	t.Fatalf("literal finding not exported: %+v", result.ArtifactFindings)
}

func TestMobSFSharedBusProgressWithOneProcessor(t *testing.T) {
	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)
	target, output := testutil.TempDir(t), testutil.TempDir(t)
	for i := 0; i < 8; i++ {
		name := filepath.Join(target, fmt.Sprintf("Class%d.smali", i))
		if err := os.WriteFile(name, []byte(".class public Lapp/Probe;\n.super Ljava/lang/Object;"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	app := NewApp()
	app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
	app.opts = &CLIOptions{EnableSASTRules: true, EnableTrackers: true}
	done := make(chan struct{})
	go func() { app.runMobSFModules(types.NewAnalysisResult(target), target, output); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("shared SAST/tracker broadcast deadlocked with one processor")
	}
}
