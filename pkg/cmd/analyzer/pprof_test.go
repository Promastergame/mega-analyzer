package main

import (
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"testing"
)

func TestProfiler_Disabled(t *testing.T) {
	p := NewProfiler("")
	if p.IsEnabled() {
		t.Error("Profiler should be disabled by default")
	}

	// Starting a disabled profiler should do nothing, but return nil error
	if err := p.Start(); err != nil {
		t.Errorf("Start() returned error: %v", err)
	}

	// Stop disabled profiler
	p.Stop()
}

func TestProfiler_EnabledPaths(t *testing.T) {
	tempDir := testutil.TempDir(t)
	cpuProf := filepath.Join(tempDir, "cpu.prof")
	memProf := filepath.Join(tempDir, "mem.prof")

	p := NewProfiler("localhost:0")
	p.Enable()

	if !p.IsEnabled() {
		t.Error("Profiler should be enabled")
	}

	if err := p.StartCPUProfile(cpuProf); err != nil {
		t.Fatalf("StartCPUProfile() returned error: %v", err)
	}

	p.StopCPUProfile()

	if err := p.WriteHeapProfile(memProf); err != nil {
		t.Fatalf("WriteHeapProfile() returned error: %v", err)
	}

	// Verify files were created
	if _, err := os.Stat(cpuProf); os.IsNotExist(err) {
		t.Error("CPU profile file was not created")
	}
	if _, err := os.Stat(memProf); os.IsNotExist(err) {
		t.Error("Mem profile file was not created")
	}
}

func TestProfilerStagedOutputSurvivesCleanup(t *testing.T) {
	dir := filepath.Join(testutil.TempDir(t), "reports")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(dir, "cpu.pprof")
	p := NewProfiler("")
	p.Enable()
	if err := p.startCPUProfile(profile, true); err != nil {
		t.Fatal(err)
	}
	defer p.StopCPUProfile()
	staged := p.cpuFile.Name()
	if _, err := os.Stat(profile); !os.IsNotExist(err) {
		t.Fatal("staged profile must not block output-directory adoption/cleaning")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := p.StopCPUProfile(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("temporary CPU profile was not removed: %v", err)
	}
	data, err := os.ReadFile(profile)
	if err != nil || len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		t.Fatalf("missing gzip CPU profile: %v", err)
	}
}
