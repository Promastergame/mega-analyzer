package axml

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportTablePreservesDirectoryAtGeneratedFilePath(t *testing.T) {
	outDir := t.TempDir()
	conflictingDir := filepath.Join(outDir, "values", "public.xml")
	payloadPath := filepath.Join(conflictingDir, "nested", "payload.bin")
	if err := os.MkdirAll(filepath.Dir(payloadPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(payloadPath, []byte("keep for analysis"), 0644); err != nil {
		t.Fatal(err)
	}

	table := &ResourceTable{Packages: []ResourcePackage{{
		ID: 0x7f,
		Types: []ResourceType{{
			ID:   1,
			Name: "string",
			Entries: []ResourceEntry{{
				ID:     0,
				Name:   "app_name",
				Values: []ConfigValue{{Config: "default", Value: "Example"}},
			}},
		}},
	}}}
	if err := ExportTable(table, outDir); err != nil {
		t.Fatalf("ExportTable: %v", err)
	}

	publicPath := filepath.Join(outDir, "values", "public.xml")
	publicXML, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatalf("read generated public.xml: %v", err)
	}
	if !strings.Contains(string(publicXML), `<public type="string" name="app_name"`) {
		t.Fatalf("public.xml was not exported: %s", publicXML)
	}

	preservedPayload := filepath.Join(outDir, "values", "public.xml_archive_conflict1", "nested", "payload.bin")
	got, err := os.ReadFile(preservedPayload)
	if err != nil || string(got) != "keep for analysis" {
		t.Fatalf("conflicting archive directory was not preserved: %q, %v", got, err)
	}
}
