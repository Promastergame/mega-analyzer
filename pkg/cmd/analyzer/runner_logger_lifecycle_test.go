package main

import (
	"bytes"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/logger"
)

func TestAppRunReleasesLoggerAndKeepsCallerLogger(t *testing.T) {
	var callerOutput bytes.Buffer
	caller, err := logger.New(logger.Config{Level: logger.InfoLevel, DisableConsole: true, ExtraWriter: &callerOutput})
	if err != nil {
		t.Fatal(err)
	}
	previous := logger.Get()
	logger.SetGlobal(caller)
	t.Cleanup(func() {
		logger.SetGlobal(previous)
		caller.Close()
	})

	app := NewApp()
	root := testutil.TempDir(t)
	for _, name := range []string{"first", "second"} {
		outputDir := filepath.Join(root, name)
		// The target validation error happens after initialization, exercising
		// the same cleanup path as a completed analysis without a large scan.
		err := app.Run([]string{"-target", filepath.Join(root, "missing"), "-output", outputDir, "-profile", "quick", "-no-profile", "-no-tui", "-quiet", "-no-color"})
		if err == nil {
			t.Fatal("missing target unexpectedly accepted")
		}
		if logger.Get() != caller {
			t.Fatal("Run failed to restore its caller's logger")
		}
		if app.runLogger != nil || app.previousLogger != nil {
			t.Fatal("Run retained a logger after returning")
		}
		if _, err := os.Stat(filepath.Join(outputDir, "analyzer.log")); err != nil {
			t.Fatalf("%s Run did not configure its own output log: %v", name, err)
		}
		// Windows rejects removal while any logger still owns the file.
		if err := os.Remove(filepath.Join(outputDir, "analyzer.log")); err != nil {
			t.Fatalf("Run left analyzer.log open: %v", err)
		}
		logger.Info("caller still owns its logger", "run", name)
	}
	if strings.Count(callerOutput.String(), "caller still owns its logger") != 2 {
		t.Fatal("Run closed the caller's logger")
	}
}

func TestCloseRunLoggerDoesNotReplaceNewerGlobal(t *testing.T) {
	caller, err := logger.New(logger.Config{DisableConsole: true})
	if err != nil {
		t.Fatal(err)
	}
	previous := logger.Get()
	defer func() { logger.SetGlobal(previous); caller.Close() }()
	app := NewApp()
	app.opts = &CLIOptions{Output: testutil.TempDir(t), Quiet: true}
	if err := app.setupLogger(); err != nil {
		t.Fatal(err)
	}
	logger.SetGlobal(caller)
	app.closeRunLogger()
	app.closeRunLogger() // cleanup is idempotent
	if logger.Get() != caller {
		t.Fatal("cleanup replaced another component's logger")
	}
}
