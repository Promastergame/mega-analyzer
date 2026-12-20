// Package testutil provides filesystem helpers shared by repository tests.
package testutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TempDir behaves like testing.T.TempDir and also retries transient Windows
// ERROR_DIR_NOT_EMPTY during cleanup. Go's testing package retries access and
// sharing violations but returns this error immediately. Persistent errors
// still fail the test after the bounded retry window.
func TempDir(t testing.TB) string {
	t.Helper()
	if runtime.GOOS != "windows" {
		return t.TempDir()
	}
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, t.Name())
	if len(name) > 64 {
		name = name[:64]
	}
	parent, err := os.MkdirTemp("", "mega-"+name+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := removeTemporaryTree(parent); err != nil {
			t.Errorf("TempDir cleanup: %v", err)
		}
	})
	// Keep a private parent for tests that create siblings of their temp dir,
	// matching testing.T.TempDir's isolation from the shared system temp root.
	dir := filepath.Join(parent, "001")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func removeTemporaryTree(path string) error {
	if runtime.GOOS != "windows" {
		err := os.RemoveAll(path)
		if !errors.Is(err, fs.ErrPermission) {
			return err
		}
		// On Unix, unlinking children requires write access to their directory.
		makeRemovable(path)
		return os.RemoveAll(path)
	}
	// Windows cleanup races that testing.T.TempDir does not survive:
	// antivirus/indexer transiently holding new files (access denied,
	// sharing violation), analyzer worker goroutines finishing writes
	// shortly after the test body returns, and read-only attributes
	// blocking unlink (ERROR_DIR_NOT_EMPTY is the visible symptom once
	// the locked members remain). Retry the whole removal for a bounded
	// window, clearing read-only attributes between attempts; each pass
	// removes everything not currently locked, so progress is monotonic.
	deadline := time.Now().Add(10 * time.Second)
	delay := 25 * time.Millisecond
	for {
		makeRemovable(path)
		err := os.RemoveAll(path)
		if err == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			return err
		}
		time.Sleep(delay)
		if delay < 250*time.Millisecond {
			delay *= 2
		}
	}
}

// makeRemovable restores owner access to entries before retrying cleanup.
// Symlinks require no permission changes on their targets.
func makeRemovable(path string) {
	_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
}
