package web

import (
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"testing"
)

// The build-mode ZIP gate keys on container magic, not the file name: a
// project ZIP renamed to .txt (or extensionless) is accepted, plain text
// is not.
func TestHasZipMagicIgnoresExtension(t *testing.T) {
	dir := testutil.TempDir(t)
	zipNamed := filepath.Join(dir, "project.txt")
	if err := os.WriteFile(zipNamed, []byte{'P', 'K', 0x03, 0x04, 0, 0, 0, 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	plainText := filepath.Join(dir, "project.zip")
	if err := os.WriteFile(plainText, []byte("not a zip at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !hasZipMagic(zipNamed) {
		t.Fatal("zip magic under .txt name rejected")
	}
	if hasZipMagic(plainText) {
		t.Fatal("plain text under .zip name accepted as zip")
	}
	if hasZipMagic(filepath.Join(dir, "missing.zip")) {
		t.Fatal("missing file reported as zip")
	}
}
