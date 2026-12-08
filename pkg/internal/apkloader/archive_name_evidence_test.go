package apkloader

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/testutil"
	"mega-analyzer/pkg/internal/types"
)

func TestFilenameBombingKeepsContentAndBoundsDiagnostics(t *testing.T) {
	name := "assets/" + strings.Repeat("long_filename_", 300) + ".bin"
	dest := testutil.TempDir(t)
	e, err := runSecurityZIP(t, securityZIP(t, map[string]string{name: "retained payload", "classes.dex": "readable code"}), dest)
	if err != nil {
		t.Fatal(err)
	}
	var anomaly, relocation bool
	for _, f := range e.GetFindings() {
		if len(f.Title) > 200 || len(f.Reason) > 400 || len(f.Payload) > 1024 {
			t.Fatalf("unbounded archive diagnostic: title=%d reason=%d evidence=%d", len(f.Title), len(f.Reason), len(f.Payload))
		}
		if strings.HasPrefix(f.Reason, "[ARCHIVE_LONG_ENTRY_NAMES]") {
			anomaly = true
			if f.Severity != types.SeverityMedium || !strings.Contains(f.Payload, "[len=") {
				t.Fatalf("missing length evidence: %+v", f)
			}
		}
		if strings.HasPrefix(f.Reason, "[ARCHIVE_PATH_LIMIT_ENTRIES_RELOCATED]") {
			relocation = true
			if !strings.Contains(f.PayloadFull, name) || f.Severity != types.SeverityInfo {
				t.Fatal("raw mapping or relocation coverage lost")
			}
		}
	}
	if !anomaly || !relocation {
		t.Fatalf("missing anomaly or relocation summary: %+v", e.GetFindings())
	}
	paths, err := filepath.Glob(filepath.Join(dest, "__mega_longpath__", "*"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("relocated file missing: %v (%v)", paths, err)
	}
	body, err := os.ReadFile(paths[0])
	if err != nil || string(body) != "retained payload" {
		t.Fatal("filename anomaly changed extracted content", err)
	}
}
