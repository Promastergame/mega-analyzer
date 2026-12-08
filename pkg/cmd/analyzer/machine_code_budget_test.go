package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/testutil"
)

func TestNativeSidecarSkipsOversizedLibraryWithCoverageReport(t *testing.T) {
	root, output := testutil.TempDir(t), testutil.TempDir(t)
	path := filepath.Join(root, "oversized.so")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(nativeCoverageELF()); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Truncate(maxSidecarNativeBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	var log bytes.Buffer
	app := &App{opts: &CLIOptions{EnableJNI: true}, output: NewOutputWithWriter(NoColorTheme(), false, &log)}
	reports, err := app.runMachineCodeSidecar(root, output)
	if err != nil || len(reports) != 1 || reports[0].Verdict != "skipped" || reports[0].Size != maxSidecarNativeBytes+1 {
		t.Fatalf("missing bounded-scan report: %+v / %v", reports, err)
	}
	if len(reports[0].Findings) != 0 || len(reports[0].Notes) != 1 || !strings.Contains(reports[0].Notes[0], "coverage incomplete") || !strings.Contains(log.String(), "skipped") {
		t.Fatalf("oversized library was treated as analyzed: %+v / %s", reports[0], log.String())
	}
	entries, err := os.ReadDir(filepath.Join(output, "machine_code", "oversized"))
	if err != nil || len(entries) < 2 {
		t.Fatalf("coverage sidecars were not saved: %v / %v", entries, err)
	}
}
