package ml

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// ═══════════════════════════════════════════════════════════════════════════════
// FAST PATHS FOR THE ANALYSIS-TIME JOURNAL ACCESS
// ═══════════════════════════════════════════════════════════════════════════════
//
// history.json is an append-only JSON array of AnalysisFeedback records and the
// single source of truth for the ml commands. A normal analysis run needs only
// two things from it: the user overrides (to install the noise/relevant filter)
// and the ability to add one record at the end. Decoding every keyword and
// library statistic of every past run for that cost ~1 s per scan once the
// journal reached 50 MB, and rewriting the whole array afterwards cost as much
// again — 70% of a small scan's wall time, with the analysis itself at 20 ms.
//
// This file keeps the on-disk format and adds:
//   - LoadHistoryShells: streams the journal and decodes only timestamp and
//     user_overrides of each record. A tiny sidecar index (<path>.idx, keyed by
//     the journal's size+mtime) serves repeat reads without touching the journal.
//   - AppendHistoryRecord: appends one record in O(record) time by replacing the
//     closing bracket. A full rewrite happens only when the record cap is reached
//     (then compacting with headroom) or the file is not in the appendable form.

const (
	historyIndexVersion = 1
	historyIndexSuffix  = ".idx"

	// compactionKeepDiv: when the record cap forces a rewrite, keep
	// maxItems - maxItems/compactionKeepDiv records so the next
	// maxItems/compactionKeepDiv appends are cheap again instead of rewriting
	// the whole journal on every run from then on.
	compactionKeepDiv = 5
)

// HistoryShells is the light view of the journal that the analysis path uses:
// the record count plus the records that carry user overrides (timestamp and
// overrides only). Records() feeds ResolveUserOverrides unchanged.
type HistoryShells struct {
	records int
	shells  []*AnalysisFeedback
}

// Len returns the number of records in the journal.
func (s *HistoryShells) Len() int { return s.records }

// Records returns the records that carry user overrides (light shells).
func (s *HistoryShells) Records() []*AnalysisFeedback { return s.shells }

// Overrides returns the active noise/relevant decisions of the journal.
func (s *HistoryShells) Overrides() []UserOverride { return ResolveUserOverrides(s.shells) }

type historyShell struct {
	Timestamp     time.Time      `json:"ts"`
	UserOverrides []UserOverride `json:"uo,omitempty"`
}

// historyIndex mirrors the journal's light view. Size and ModNs of the journal
// make a stale index self-detecting: any writer of the journal (this process,
// another analyzer run, an external tool) changes at least one of them.
type historyIndex struct {
	Version int            `json:"v"`
	Size    int64          `json:"size"`
	ModNs   int64          `json:"mtime_ns"`
	Records int            `json:"records"`
	Shells  []historyShell `json:"shells,omitempty"`
}

func historyIndexPath(path string) string { return path + historyIndexSuffix }

func shellOf(fb *AnalysisFeedback) *AnalysisFeedback {
	return &AnalysisFeedback{Timestamp: fb.Timestamp, UserOverrides: fb.UserOverrides}
}

func shellsFromRecords(records []*AnalysisFeedback) *HistoryShells {
	s := &HistoryShells{records: len(records)}
	for _, r := range records {
		if r != nil && len(r.UserOverrides) > 0 {
			s.shells = append(s.shells, shellOf(r))
		}
	}
	return s
}

func (s *HistoryShells) withShell(fb *AnalysisFeedback) *HistoryShells {
	next := &HistoryShells{records: s.records + 1, shells: s.shells}
	if fb != nil && len(fb.UserOverrides) > 0 {
		next.shells = append(append([]*AnalysisFeedback(nil), s.shells...), shellOf(fb))
	}
	return next
}

func (s *HistoryShells) toIndex(size, modNs int64) historyIndex {
	idx := historyIndex{Version: historyIndexVersion, Size: size, ModNs: modNs, Records: s.records}
	for _, r := range s.shells {
		idx.Shells = append(idx.Shells, historyShell{Timestamp: r.Timestamp, UserOverrides: r.UserOverrides})
	}
	return idx
}

func (idx historyIndex) toShells() *HistoryShells {
	s := &HistoryShells{records: idx.Records}
	for _, sh := range idx.Shells {
		s.shells = append(s.shells, &AnalysisFeedback{Timestamp: sh.Timestamp, UserOverrides: sh.UserOverrides})
	}
	return s
}

func journalKey(path string) (int64, int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	return info.Size(), info.ModTime().UnixNano(), nil
}

func readHistoryIndex(path string, size, modNs int64) (*HistoryShells, bool) {
	data, err := os.ReadFile(historyIndexPath(path))
	if err != nil {
		return nil, false
	}
	var idx historyIndex
	if json.Unmarshal(data, &idx) != nil || idx.Version != historyIndexVersion ||
		idx.Size != size || idx.ModNs != modNs {
		return nil, false
	}
	return idx.toShells(), true
}

func refreshHistoryIndex(path string, shells *HistoryShells) error {
	size, modNs, err := journalKey(path)
	if err != nil {
		return err
	}
	data, err := json.Marshal(shells.toIndex(size, modNs))
	if err != nil {
		return err
	}
	idxPath := historyIndexPath(path)
	tmp := fmt.Sprintf("%s.%d.tmp", idxPath, os.Getpid())
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	return os.Rename(tmp, idxPath)
}

// LoadHistoryShells returns the light view of the journal at path without
// decoding the bulk statistics. A missing journal yields an empty view; a
// corrupt one returns an error (the full loader reports the same corruption).
func LoadHistoryShells(path string) (*HistoryShells, error) {
	size, modNs, err := journalKey(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &HistoryShells{}, nil
		}
		return nil, err
	}
	if shells, ok := readHistoryIndex(path, size, modNs); ok {
		return shells, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	shells, n, err := scanJournalShells(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("corrupt history file: %w", err)
	}
	shells.records = n
	// Best effort: without an index the next run simply streams the journal.
	_ = refreshHistoryIndex(path, shells)
	return shells, nil
}

// LoadHistoryShellsDefault loads the light view from the default journal path.
func LoadHistoryShellsDefault() (*HistoryShells, error) {
	path, err := DefaultHistoryPath()
	if err != nil {
		return nil, err
	}
	return LoadHistoryShells(path)
}

// scanJournalShells streams a JSON array of records and keeps only timestamp
// and user_overrides of each. Unknown fields are skipped by the tokenizer
// without allocation. On a truncated tail it returns the records decoded so
// far, which repairJournal uses to restore the journal.
func scanJournalShells(r io.Reader) (*HistoryShells, int, error) {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return &HistoryShells{}, 0, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return &HistoryShells{}, 0, errors.New("expected a JSON array of records")
	}
	shells := &HistoryShells{}
	n := 0
	for dec.More() {
		var shell historyShell
		if err := dec.Decode(&shell); err != nil {
			return shells, n, err
		}
		n++
		if len(shell.UserOverrides) > 0 {
			shells.shells = append(shells.shells, &AnalysisFeedback{
				Timestamp:     shell.Timestamp,
				UserOverrides: shell.UserOverrides,
			})
		}
	}
	if _, err := dec.Token(); err != nil {
		return shells, n, err
	}
	return shells, n, nil
}

// ═══════════════════════════════════════════════════════════════════════════════
// APPEND-ONLY WRITE
// ═══════════════════════════════════════════════════════════════════════════════

// AppendHistoryRecord appends one record to the journal at path and returns
// the new record count. Existing records are not decoded: the closing bracket
// of the compact array is replaced by ",<record>]" in place, so the cost is
// proportional to the new record, not to the journal. A full rewrite (load,
// trim, save) happens only when the record cap is reached — keeping
// maxItems - maxItems/5 records so the next appends are cheap again — or when
// the journal is not in the compact appendable form (legacy indented files are
// normalized once).
func AppendHistoryRecord(path string, fb *AnalysisFeedback) (int, error) {
	return appendHistoryRecord(path, fb, DefaultMaxHistory)
}

func appendHistoryRecord(path string, fb *AnalysisFeedback, maxItems int) (int, error) {
	if fb == nil {
		return 0, errors.New("history: nil feedback record")
	}
	if maxItems <= 0 {
		maxItems = DefaultMaxHistory
	}
	data, err := json.Marshal(fb)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return 0, err
	}

	size, modNs, err := journalKey(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return 0, err
		}
		// Fresh journal: "[<record>]" written atomically.
		body := make([]byte, 0, len(data)+2)
		body = append(body, '[')
		body = append(body, data...)
		body = append(body, ']')
		if err := writeJournalAtomic(path, body); err != nil {
			return 0, err
		}
		return 1, refreshHistoryIndex(path, (&HistoryShells{}).withShell(fb))
	}

	tail, appendable := journalTail(path, size)
	if !appendable {
		return rewriteJournalWith(path, fb, maxItems)
	}
	shells, ok := readHistoryIndex(path, size, modNs)
	if !ok {
		// Index missing or stale: count the records by streaming the journal once
		// (this also rebuilds the index). A corrupt journal goes through repair.
		loaded, err := LoadHistoryShells(path)
		if err != nil {
			return rewriteJournalWith(path, fb, maxItems)
		}
		shells = loaded
	}
	if shells.records >= maxItems {
		return rewriteJournalWith(path, fb, maxItems)
	}
	if err := appendJournalTail(path, tail, shells.records == 0, data); err != nil {
		return 0, err
	}
	return shells.records + 1, refreshHistoryIndex(path, shells.withShell(fb))
}

// journalTail reports the offset of the array's closing bracket and whether
// the file is in the compact appendable form: exactly "[]" or ending in "}]".
// Legacy indented files (whitespace before the bracket) are not appendable and
// get normalized by a full rewrite.
func journalTail(path string, size int64) (int64, bool) {
	if size < 2 {
		return 0, false
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	var head [1]byte
	if _, err := f.ReadAt(head[:], 0); err != nil || head[0] != '[' {
		return 0, false
	}
	var tail [2]byte
	if _, err := f.ReadAt(tail[:], size-2); err != nil {
		return 0, false
	}
	switch {
	case bytes.Equal(tail[:], []byte("[]")), bytes.Equal(tail[:], []byte("}]")):
		return size - 1, true
	}
	return 0, false
}

// appendJournalTail replaces the closing bracket at tail with the new record.
func appendJournalTail(path string, tail int64, empty bool, record []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(tail); err != nil {
		return err
	}
	payload := make([]byte, 0, len(record)+2)
	if !empty {
		payload = append(payload, ',')
	}
	payload = append(payload, record...)
	payload = append(payload, ']')
	if _, err := f.WriteAt(payload, tail); err != nil {
		return err
	}
	return f.Sync()
}

// rewriteJournalWith is the slow path: load the whole journal, trim it to the
// cap with headroom when needed, append the record and write everything back
// atomically. A journal that fails to load is repaired once (a truncated tail
// from an interrupted append loses only that last partial record).
func rewriteJournalWith(path string, fb *AnalysisFeedback, maxItems int) (int, error) {
	h, err := LoadHistory(path)
	if err != nil {
		if !repairJournal(path) {
			return 0, err
		}
		if h, err = LoadHistory(path); err != nil {
			return 0, err
		}
	}
	h.mu.Lock()
	h.maxItems = maxItems
	if len(h.records) >= maxItems {
		keep := maxItems - maxItems/compactionKeepDiv
		h.records = append([]*AnalysisFeedback(nil), h.records[len(h.records)-keep:]...)
	}
	h.mu.Unlock()
	h.Append(fb)
	if err := h.Save(); err != nil {
		return 0, err
	}
	return h.Len(), nil
}

// repairJournal truncates a journal whose tail was cut off mid-record back to
// the last complete record and closes the array. It reports whether the file
// was rewritten; a file that does not even start with an array is left alone.
func repairJournal(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	body, ok := completeJournalPrefix(f)
	f.Close()
	if !ok {
		return false
	}
	// The journal handle is closed: Windows refuses to rename over an open file.
	return writeJournalAtomic(path, body) == nil
}

// completeJournalPrefix returns the journal up to and including its last
// complete record with the array closed, or ok=false when the array is
// complete, is not an array at all, or no byte could be recovered.
func completeJournalPrefix(f *os.File) ([]byte, bool) {
	dec := json.NewDecoder(bufio.NewReaderSize(f, 1<<20))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, false
	}
	lastGood := dec.InputOffset()
	for dec.More() {
		var shell historyShell
		if err := dec.Decode(&shell); err != nil {
			break
		}
		lastGood = dec.InputOffset()
	}
	if _, err := dec.Token(); err == nil {
		return nil, false // the array was complete after all
	}

	body := make([]byte, lastGood+1)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, false
	}
	if _, err := io.ReadFull(f, body[:lastGood]); err != nil {
		return nil, false
	}
	body[lastGood] = ']'
	if !json.Valid(body) {
		return nil, false
	}
	return body, true
}

// writeJournalAtomic writes body to path through a temp file and rename, so a
// crash never leaves a half-written journal behind.
func writeJournalAtomic(path string, body []byte) error {
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	defer os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(body)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp, path)
}
