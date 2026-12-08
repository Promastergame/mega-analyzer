package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/testutil"
	"mega-analyzer/pkg/internal/types"
)

func TestNativeSidecarsKeepABIPathsWithoutLocalTarget(t *testing.T) {
	root, output := testutil.TempDir(t), testutil.TempDir(t)
	for _, abi := range []string{"arm64-v8a", "x86"} {
		member := filepath.Join(root, "lib", abi, "transport.so")
		if err := os.MkdirAll(filepath.Dir(member), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(member, []byte("\x7fELF\x02\x01\x01\x00"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	app := &App{opts: &CLIOptions{EnableJNI: true}, output: NewOutputWithWriter(NoColorTheme(), false, io.Discard)}
	reports, err := app.runMachineCodeSidecar(root, output)
	if err != nil || len(reports) != 2 {
		t.Fatalf("missing ABI reports: %v / %+v", err, reports)
	}
	for _, abi := range []string{"arm64-v8a", "x86"} {
		dir := filepath.Join(output, "machine_code", "lib", abi, "transport")
		data, err := os.ReadFile(filepath.Join(dir, "machine_code.json"))
		if err != nil {
			t.Fatal(err)
		}
		var report types.MachineCodeReport
		if err := json.Unmarshal(data, &report); err != nil {
			t.Fatal(err)
		}
		if report.Target != "lib/"+abi+"/transport.so" || strings.Contains(string(data), root) {
			t.Fatalf("unsafe Target or missing ABI: %s", data)
		}
		data, err = os.ReadFile(filepath.Join(dir, "MACHINE_CODE.md"))
		if err != nil || strings.Contains(string(data), root) {
			t.Fatalf("unsafe Markdown target: %v / %s", err, data)
		}
	}
	if !filepath.IsAbs(reports[0].Target) {
		t.Fatal("sidecar writing changed internal file identity")
	}
}
