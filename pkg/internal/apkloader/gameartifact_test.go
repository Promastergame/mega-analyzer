package apkloader

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestDetectGameArtifacts(t *testing.T) {
	dir := t.TempDir()

	rpa := filepath.Join(dir, "scripts.rpa")
	os.WriteFile(rpa, []byte("RPA-3.0 0000000000000100 42424242\nMade with Ren'Py."), 0o644)
	if typ, err := DetectInputType(rpa); err != nil || typ != InputTypeRenPyArchive {
		t.Fatalf("rpa: typ=%v err=%v", typ, err)
	}

	icns := filepath.Join(dir, "icon.icns")
	os.WriteFile(icns, []byte("icns\x00\x00\x00\x08"), 0o644)
	if typ, err := DetectInputType(icns); err != nil || typ != InputTypeICNSFile {
		t.Fatalf("icns: typ=%v err=%v", typ, err)
	}

	proj := filepath.Join(dir, "MyGame")
	os.MkdirAll(filepath.Join(proj, "game"), 0o755)
	os.WriteFile(filepath.Join(proj, "game", "audio.rpa"), []byte("RPA-3.0 0000000000000100 42424242\nMade with Ren'Py."), 0o644)
	if typ, err := DetectInputType(proj); err != nil || typ != InputTypeRenPyProject {
		t.Fatalf("project: typ=%v err=%v", typ, err)
	}
}

func TestPrepareICNSStagesSummary(t *testing.T) {
	dir := t.TempDir()
	icns := filepath.Join(dir, "icon.icns")
	// Minimal valid icns: header + one 8-byte entry (ic08, no payload).
	data := []byte("icns\x00\x00\x00\x10ic08\x00\x00\x00\x08")
	os.WriteFile(icns, data, 0o644)

	e := NewExtractor()
	out, err := e.PrepareInputWithOptions(context.Background(), icns, PrepareOptions{})
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	defer os.RemoveAll(out)
	body, err := os.ReadFile(filepath.Join(out, "artifact.txt"))
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if len(body) == 0 {
		t.Fatal("empty summary")
	}
}
