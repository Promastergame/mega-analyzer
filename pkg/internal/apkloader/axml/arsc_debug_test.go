package axml

import (
	"os"
	"testing"
)

// Env-guarded debug test: ARSC_DEBUG_FILE=<path to resources.arsc>.
func TestARSCDebugFromEnv(t *testing.T) {
	path := os.Getenv("ARSC_DEBUG_FILE")
	if path == "" {
		t.Skip("ARSC_DEBUG_FILE not set")
	}
	table, err := ParseARSCFile(path)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	t.Logf("packages=%d globalStrings=%d", len(table.Packages), len(table.GlobalStrings))
	for i := range table.Packages {
		t.Logf("pkg %s id=%#x types=%d", table.Packages[i].Name, table.Packages[i].ID, len(table.Packages[i].Types))
		for j := range table.Packages[i].Types {
			if table.Packages[i].Types[j].Name != "string" {
				continue
			}
			for k := range table.Packages[i].Types[j].Entries {
				e := &table.Packages[i].Types[j].Entries[k]
				t.Logf("  string entry %s id=%#x values=%+v", e.Name, e.ID, e.Values)
			}
		}
	}
	for i, s := range table.GlobalStrings {
		t.Logf("global[%d] = %q", i, s)
	}
	t.Logf("ResolveByName(string, app_name) = %q", table.ResolveByName("string", "app_name"))
}
