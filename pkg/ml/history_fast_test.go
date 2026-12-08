package ml

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// journalText returns the raw journal file content.
func journalText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAppendHistoryRecord_FreshAndSubsequent(t *testing.T) {
	path := tempHistoryPath(t)

	n, err := AppendHistoryRecord(path, makeFeedback("first", 1, 0.5))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("first append: records = %d, want 1", n)
	}
	if got := journalText(t, path); !strings.HasPrefix(got, "[{") || !strings.HasSuffix(got, "}]") {
		t.Fatalf("fresh journal should be a compact array, got %q…%q", got[:2], got[len(got)-2:])
	}

	// Second record replaces the closing bracket; the first record is untouched.
	before := journalText(t, path)
	n, err = AppendHistoryRecord(path, makeFeedback("second", 2, 0.5))
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("second append: records = %d, want 2", n)
	}
	after := journalText(t, path)
	if !strings.HasPrefix(after, before[:len(before)-1]+",") {
		t.Fatalf("append must keep the existing bytes and add \",<record>]\"")
	}

	// The full loader agrees with what the fast path wrote.
	h, err := LoadHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	if h.Len() != 2 || h.Last().APKName != "second" {
		t.Fatalf("full load after appends: len=%d last=%q", h.Len(), h.Last().APKName)
	}

	// The index tracks the journal so the next run skips streaming it.
	size, modNs := mustJournalKey(t, path)
	idx, ok := readHistoryIndex(path, size, modNs)
	if !ok || idx.records != 2 {
		t.Fatalf("index should hold 2 records, ok=%v idx=%+v", ok, idx)
	}
}

func mustJournalKey(t *testing.T, path string) (int64, int64) {
	t.Helper()
	size, modNs, err := journalKey(path)
	if err != nil {
		t.Fatal(err)
	}
	return size, modNs
}

func TestAppendHistoryRecord_NormalizesLegacyIndentedJournal(t *testing.T) {
	path := tempHistoryPath(t)
	records := []*AnalysisFeedback{makeFeedback("legacy1", 1, 0.5), makeFeedback("legacy2", 2, 0.5)}
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	n, err := AppendHistoryRecord(path, makeFeedback("new", 3, 0.5))
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("records = %d, want 3", n)
	}
	if strings.Contains(journalText(t, path), "\n") {
		t.Fatal("legacy indented journal should be rewritten in compact form")
	}
	h, err := LoadHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	if h.Len() != 3 || h.Last().APKName != "new" || h.LastN(3)[0].APKName != "legacy1" {
		t.Fatalf("legacy records must survive normalization: %+v", h.Snapshot())
	}
}

func TestAppendHistoryRecord_CapCompactsWithHeadroom(t *testing.T) {
	path := tempHistoryPath(t)
	const maxItems = 10
	for i := 0; i < maxItems; i++ {
		if _, err := appendHistoryRecord(path, makeFeedback("app", i, 0.5), maxItems); err != nil {
			t.Fatal(err)
		}
	}
	// Reaching the cap compacts to maxItems - maxItems/5 and then appends.
	n, err := appendHistoryRecord(path, makeFeedback("app", 99, 0.5), maxItems)
	if err != nil {
		t.Fatal(err)
	}
	want := maxItems - maxItems/compactionKeepDiv + 1
	if n != want {
		t.Fatalf("records after compaction = %d, want %d", n, want)
	}
	h, err := LoadHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	if h.Len() != want {
		t.Fatalf("full load: len=%d want %d", h.Len(), want)
	}
	oldest := h.LastN(want)[0]
	if oldest.TotalMatches != maxItems-want+1 {
		t.Fatalf("oldest kept record = #%d, want #%d", oldest.TotalMatches, maxItems-want+1)
	}
}

func TestAppendHistoryRecord_RepairsTruncatedTail(t *testing.T) {
	path := tempHistoryPath(t)
	if _, err := AppendHistoryRecord(path, makeFeedback("keep", 1, 0.5)); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendHistoryRecord(path, makeFeedback("keep2", 2, 0.5)); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash in the middle of an append: cut the last record in half.
	// Only that partial record is lost; the complete ones are kept.
	full := journalText(t, path)
	cut := full[:len(full)-40]
	if err := os.WriteFile(path, []byte(cut), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHistory(path); err == nil {
		t.Fatal("truncated journal must not load as-is")
	}

	n, err := AppendHistoryRecord(path, makeFeedback("after", 3, 0.5))
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("records = %d, want 2 (one kept + one new)", n)
	}
	h, err := LoadHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	if h.Len() != 2 || h.Last().APKName != "after" || h.LastN(2)[0].APKName != "keep" {
		t.Fatalf("repair must keep complete records: %+v", h.Snapshot())
	}
	shells, err := LoadHistoryShells(path)
	if err != nil || shells.Len() != 2 {
		t.Fatalf("shells after repair: shells=%+v err=%v", shells, err)
	}
}

func TestAppendHistoryRecord_RejectsGarbage(t *testing.T) {
	path := tempHistoryPath(t)
	if err := os.WriteFile(path, []byte("not json!!!"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendHistoryRecord(path, makeFeedback("x", 1, 0.5)); err == nil {
		t.Fatal("garbage journal must not be silently replaced")
	}
	if got := journalText(t, path); got != "not json!!!" {
		t.Fatalf("garbage journal must be left untouched, got %q", got)
	}
}

func TestLoadHistoryShells_MatchesFullLoad(t *testing.T) {
	path := tempHistoryPath(t)
	first := makeFeedback("one", 1, 0.5)
	first.Timestamp = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	first.UserOverrides = []UserOverride{{Keyword: "crypto", Action: FeedbackNoise, Timestamp: first.Timestamp}}
	second := makeFeedback("two", 2, 0.5)
	second.UserOverrides = []UserOverride{{Keyword: "crypto", Action: FeedbackRelevant, Timestamp: time.Now()}}
	third := makeFeedback("three", 3, 0.5)

	h, _ := LoadHistory(path)
	h.Append(first)
	h.Append(second)
	h.Append(third)
	if err := h.Save(); err != nil {
		t.Fatal(err)
	}

	shells, err := LoadHistoryShells(path)
	if err != nil {
		t.Fatal(err)
	}
	if shells.Len() != 3 {
		t.Fatalf("Len = %d, want 3", shells.Len())
	}
	if len(shells.Records()) != 2 {
		t.Fatalf("only records with overrides should be kept, got %d", len(shells.Records()))
	}
	full, _ := LoadHistory(path)
	want := ResolveUserOverrides(full.Snapshot())
	got := shells.Overrides()
	if len(got) != 1 || len(want) != 1 || got[0].Action != want[0].Action || got[0].Keyword != want[0].Keyword {
		t.Fatalf("overrides from shells = %+v, full load = %+v", got, want)
	}
	if got[0].Action != FeedbackRelevant {
		t.Fatalf("newest decision must win, got %q", got[0].Action)
	}
}

func TestLoadHistoryShells_IndexServesRepeatReadsAndDetectsChange(t *testing.T) {
	path := tempHistoryPath(t)
	if _, err := AppendHistoryRecord(path, makeFeedback("one", 1, 0.5)); err != nil {
		t.Fatal(err)
	}
	idxPath := historyIndexPath(path)
	if _, err := os.Stat(idxPath); err != nil {
		t.Fatalf("index should be written next to the journal: %v", err)
	}
	shells, err := LoadHistoryShells(path)
	if err != nil {
		t.Fatal(err)
	}
	if shells.Len() != 1 {
		t.Fatalf("Len = %d, want 1", shells.Len())
	}

	// An external writer (another tool, an older analyzer) changes the journal
	// without touching the index: the stale index must be detected by size.
	external, err := json.Marshal([]*AnalysisFeedback{makeFeedback("a", 1, 0.5), makeFeedback("b", 2, 0.5), makeFeedback("c", 3, 0.5)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, external, 0644); err != nil {
		t.Fatal(err)
	}
	shells, err = LoadHistoryShells(path)
	if err != nil {
		t.Fatal(err)
	}
	if shells.Len() != 3 {
		t.Fatalf("Len after external change = %d, want 3 (stale index must not be used)", shells.Len())
	}
	size, modNs := mustJournalKey(t, path)
	idx, ok := readHistoryIndex(path, size, modNs)
	if !ok || idx.records != 3 {
		t.Fatalf("index should be rebuilt after the change, ok=%v records=%d", ok, idx.records)
	}
}

func TestLoadHistoryShells_MissingAndCorrupt(t *testing.T) {
	path := tempHistoryPath(t)
	shells, err := LoadHistoryShells(path)
	if err != nil || shells.Len() != 0 {
		t.Fatalf("missing journal: shells=%+v err=%v", shells, err)
	}
	if _, err := os.Stat(historyIndexPath(path)); !os.IsNotExist(err) {
		t.Fatal("no index should be written for a missing journal")
	}
	if err := os.WriteFile(path, []byte("not json!!!"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHistoryShells(path); err == nil || !strings.Contains(err.Error(), "corrupt history file") {
		t.Fatalf("corrupt journal must report the same error as the full loader, got %v", err)
	}
	if _, err := os.Stat(historyIndexPath(path)); !os.IsNotExist(err) {
		t.Fatal("corrupt journal must not get an index")
	}
}

func TestHistoryShells_OverridesOrderUsesRecordTimestampFallback(t *testing.T) {
	path := tempHistoryPath(t)
	// Older record: the override carries no timestamp, so the record's own
	// timestamp must order it (as the full loader does through the same resolver).
	older := makeFeedback("one", 1, 0.5)
	older.Timestamp = time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC)
	older.UserOverrides = []UserOverride{{Keyword: "debug", Action: FeedbackNoise}}
	if _, err := AppendHistoryRecord(path, older); err != nil {
		t.Fatal(err)
	}
	newer := makeFeedback("two", 2, 0.5)
	newer.UserOverrides = []UserOverride{{Keyword: "debug", Action: FeedbackRelevant, Timestamp: time.Now()}}
	if _, err := AppendHistoryRecord(path, newer); err != nil {
		t.Fatal(err)
	}
	shells, err := LoadHistoryShells(path)
	if err != nil {
		t.Fatal(err)
	}
	got := shells.Overrides()
	if len(got) != 1 || got[0].Keyword != "debug" || got[0].Action != FeedbackRelevant {
		t.Fatalf("newest decision must win with the record-timestamp fallback, got %+v", got)
	}
	full, _ := LoadHistory(path)
	want := ResolveUserOverrides(full.Snapshot())
	if len(want) != 1 || want[0].Action != got[0].Action {
		t.Fatalf("shells and full load disagree: %+v vs %+v", got, want)
	}
}

func TestSave_RefreshesIndexAndWritesCompact(t *testing.T) {
	path := tempHistoryPath(t)
	h, _ := LoadHistory(path)
	h.Append(makeFeedback("one", 1, 0.5))
	if err := h.Save(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(journalText(t, path), "\n") {
		t.Fatal("Save must write compact JSON")
	}
	// Save without changes must not touch journal or index.
	idx := historyIndexPath(path)
	before, _ := os.Stat(idx)
	time.Sleep(10 * time.Millisecond)
	if err := h.Save(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(idx)
	if !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("save without changes must not rewrite the index")
	}
	shells, err := LoadHistoryShells(path)
	if err != nil || shells.Len() != 1 {
		t.Fatalf("index written by Save must serve the shells: shells=%+v err=%v", shells, err)
	}
}

func TestAppendHistoryRecord_RecordWithOverridesIsVisibleToShells(t *testing.T) {
	path := tempHistoryPath(t)
	if _, err := AppendHistoryRecord(path, makeFeedback("one", 1, 0.5)); err != nil {
		t.Fatal(err)
	}
	fb := makeFeedback("two", 2, 0.5)
	fb.UserOverrides = []UserOverride{{Path: "Landroidx/", Action: FeedbackNoise, Timestamp: time.Now()}}
	if _, err := AppendHistoryRecord(path, fb); err != nil {
		t.Fatal(err)
	}
	shells, err := LoadHistoryShells(path)
	if err != nil {
		t.Fatal(err)
	}
	got := shells.Overrides()
	if len(got) != 1 || got[0].Path != "Landroidx/" {
		t.Fatalf("appended override must be visible through the shells, got %+v", got)
	}
	// The full loader sees the same journal.
	full, _ := LoadHistory(path)
	if len(full.Last().UserOverrides) != 1 {
		t.Fatalf("full load lost the override: %+v", full.Last().UserOverrides)
	}
}

func TestRepairJournal_LeavesCompleteAndNonArrayFilesAlone(t *testing.T) {
	dir := testTempDir(t)
	complete := filepath.Join(dir, "complete.json")
	if err := os.WriteFile(complete, []byte("[{\"id\":\"a\"}]"), 0644); err != nil {
		t.Fatal(err)
	}
	if repairJournal(complete) {
		t.Fatal("a complete journal must not be rewritten")
	}
	notArray := filepath.Join(dir, "object.json")
	if err := os.WriteFile(notArray, []byte("{\"id\":\"a\""), 0644); err != nil {
		t.Fatal(err)
	}
	if repairJournal(notArray) {
		t.Fatal("a file that is not an array must be left alone")
	}
	if got := journalText(t, notArray); got != "{\"id\":\"a\"" {
		t.Fatalf("non-array file changed: %q", got)
	}
}
