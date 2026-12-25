package pipeline

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

type renpyTestEntry struct {
	name string
	body []byte
}

func renpyTarFixture(t *testing.T, entries []renpyTestEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, entry := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o644, Size: int64(len(entry.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func renpyZipFixture(t *testing.T, entries []renpyTestEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		w, err := zw.Create(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeRenPyRuntimeDirs(t *testing.T, root string) {
	t.Helper()
	for _, dir := range []string{
		filepath.Join(root, "smali", "org", "renpy", "android"),
		filepath.Join(root, "smali", "org", "kamranzafar", "jtar"),
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "Stub.smali"), []byte(".class public LStub;"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func writeAsset(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Legacy Ren'Py Android ships the whole game tree as a tar under
// assets/private.mp3, larger than the recovery read budget. It must be
// classified as a known asset archive, not a partial-coverage issue.
func TestRenPyPrivateMP3TarIsKnownAssetArchive(t *testing.T) {
	root := testutil.TempDir(t)
	writeRenPyRuntimeDirs(t, root)
	large := make([]byte, embeddedCodeMaxBytes+4096)
	writeAsset(t, root, "assets/private.mp3", renpyTarFixture(t, []renpyTestEntry{
		{name: "game/script.rpy", body: []byte("label start:\n    jump nowhere")},
		{name: "game/archive.rpa", body: []byte("RPA-3.0 fake")},
		{name: "renpy/engine.py", body: []byte("# renpy")},
		{name: "game/audio/theme.ogg", body: large},
	}))

	assets, _, issues := readEmbeddedAssets(root)
	if _, present := assets["assets/private.mp3"]; present {
		t.Fatal("renpy tar asset should be classified, not loaded as a recovery candidate")
	}
	for _, issue := range issues {
		if issue.Source == "assets/private.mp3" {
			t.Fatalf("renpy asset archive manufactured a recovery issue: %+v", issue)
		}
	}

	records := discoverKnownAssetArchives(root, nil)
	if len(records) != 1 {
		t.Fatalf("expected one known asset archive, got %+v", records)
	}
	record := records[0]
	if record.Path != "assets/private.mp3" || record.Format != "tar" || !record.RenPy || record.Entries < 4 {
		t.Fatalf("unexpected record: %+v", record)
	}
	if !strings.Contains(strings.Join(record.Evidence, ";"), "org.renpy.android") {
		t.Fatalf("record evidence missing renpy runtime: %+v", record.Evidence)
	}

	items := renPyAssetArchiveFindings(&types.AnalysisResult{CodeRecovery: &types.CodeRecoverySummary{KnownAssetArchives: records}})
	if len(items) != 1 || items[0].RuleID != renPyAssetArchiveRule || items[0].Kind != finding.KindInventory || items[0].Severity != "info" {
		t.Fatalf("unexpected renpy archive findings: %+v", items)
	}
	if !strings.Contains(items[0].Title, "Ren'Py asset archive") {
		t.Fatalf("finding title does not label the archive: %q", items[0].Title)
	}
}

func TestRenPyPrivateMP3ZipVariantIsKnownAssetArchive(t *testing.T) {
	root := testutil.TempDir(t)
	writeRenPyRuntimeDirs(t, root)
	writeAsset(t, root, "assets/private.mp3", renpyZipFixture(t, []renpyTestEntry{
		{name: "game/script.rpy", body: []byte("label start:")},
		{name: "game/images/bg.png", body: []byte("\x89PNG")},
	}))
	records := discoverKnownAssetArchives(root, nil)
	if len(records) != 1 || records[0].Format != "zip" || records[0].Entries != 2 {
		t.Fatalf("unexpected zip records: %+v", records)
	}
	assets, _, issues := readEmbeddedAssets(root)
	if _, present := assets["assets/private.mp3"]; present || len(issues) != 0 {
		t.Fatalf("zip renpy asset not classified cleanly: assets=%d issues=%+v", len(assets), issues)
	}
}

// Without Ren'Py evidence, an oversized tar under a media name keeps its
// honest budget issue: magic alone does not prove a benign game layout.
func TestDisguisedTarWithoutRenPyEvidenceKeepsBudgetIssue(t *testing.T) {
	root := testutil.TempDir(t)
	large := make([]byte, embeddedCodeMaxBytes+4096)
	writeAsset(t, root, "assets/private.mp3", renpyTarFixture(t, []renpyTestEntry{
		{name: "blob000.bin", body: large},
		{name: "blob001.bin", body: []byte("x")},
	}))
	if records := discoverKnownAssetArchives(root, nil); len(records) != 0 {
		t.Fatalf("tar without renpy evidence classified as known archive: %+v", records)
	}
	_, _, issues := readEmbeddedAssets(root)
	found := false
	for _, issue := range issues {
		if issue.Source == "assets/private.mp3" && strings.Contains(issue.Reason, "budget") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected budget issue for unclassified oversized tar, got %+v", issues)
	}
}

// A Ren'Py-shaped archive carrying Android code entries is never waved
// through as game data.
func TestRenPyArchiveWithDEXEntryIsNotClassified(t *testing.T) {
	root := testutil.TempDir(t)
	writeRenPyRuntimeDirs(t, root)
	writeAsset(t, root, "assets/private.mp3", renpyTarFixture(t, []renpyTestEntry{
		{name: "game/script.rpy", body: []byte("label start:")},
		{name: "game/payload.dex", body: append([]byte("dex\n039\x00"), make([]byte, 64)...)},
	}))
	if records := discoverKnownAssetArchives(root, nil); len(records) != 0 {
		t.Fatalf("archive with .dex entry classified as benign renpy data: %+v", records)
	}
}
