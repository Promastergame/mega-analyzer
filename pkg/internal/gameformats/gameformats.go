// Package gameformats recognises Ren'Py game artifacts (.rpa archives,
// .rpy/.rpyc scripts) and macOS .icns icons without extracting or
// executing any of their contents.
//
// RPA header (Ren'Py):  "RPA-3.0 <index-offset-hex> <key-hex>\n"
// followed by a human-readable line such as "Made with Ren'Py."
// The index at the offset is a pickled dict, so this package only
// reports the header facts; it never unpickles untrusted data.
//
// ICNS header (Apple): "icns" + big-endian total length, then entries
// of (4-byte OSType, big-endian length including the 8-byte header).
package gameformats

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Kind describes a recognised game artifact.
type Kind string

const (
	KindUnknown        Kind = "unknown"
	KindRPA            Kind = "rpa"            // Ren'Py archive (.rpa)
	KindICNS           Kind = "icns"           // Apple icon (.icns)
	KindRenPyScript    Kind = "renpy-script"   // .rpy / .rpym source
	KindRenPyCompiled  Kind = "renpy-compiled" // .rpyc / .rpymc compiled script
)

// RPAInfo is the parsed RPA-3.0/RPA-2.0 header line.
type RPAInfo struct {
	Version     string // "3.0" or "2.0"
	IndexOffset uint64 // hex offset of the pickled index
	Key         uint32 // hex XOR key from the header
	Banner      string // trimmed text after the header line (<=120 chars)
}

// ParseRPAHeader parses the first line of an RPA archive.
// It returns ok=false for anything that is not a well-formed header.
func ParseRPAHeader(data []byte) (RPAInfo, bool) {
	line, banner, found := bytes.Cut(data, []byte{'\n'})
	if !found {
		return RPAInfo{}, false
	}
	fields := strings.Fields(string(line))
	if len(fields) != 3 || !strings.HasPrefix(fields[0], "RPA-") {
		return RPAInfo{}, false
	}
	version := strings.TrimPrefix(fields[0], "RPA-")
	if version != "2.0" && version != "3.0" {
		return RPAInfo{}, false
	}
	off, err := strconv.ParseUint(fields[1], 16, 64)
	if err != nil {
		return RPAInfo{}, false
	}
	key, err := strconv.ParseUint(fields[2], 16, 32)
	if err != nil {
		return RPAInfo{}, false
	}
	b := strings.TrimSpace(string(banner))
	if len(b) > 120 {
		b = b[:120]
	}
	return RPAInfo{Version: version, IndexOffset: off, Key: uint32(key), Banner: b}, true
}

// IsRPAHeader reports whether data starts with an RPA magic+version.
func IsRPAHeader(data []byte) bool {
	_, ok := ParseRPAHeader(data)
	return ok
}

// ICNSEntry is one image inside an .icns container.
type ICNSEntry struct {
	Type string // OSType, e.g. "ic08", "ic09", "is32"
	Size uint32 // total entry size, including its 8-byte header
}

// ICNSInfo is the parsed table of contents of an .icns file.
type ICNSInfo struct {
	TotalSize uint32 // declared total size from the header
	Entries   []ICNSEntry
}

// ParseICNS walks the entry table of an .icns blob.
// ok=false when the magic, total size, or any entry bounds are invalid.
func ParseICNS(data []byte) (ICNSInfo, bool) {
	if len(data) < 8 || string(data[:4]) != "icns" {
		return ICNSInfo{}, false
	}
	total := binary.BigEndian.Uint32(data[4:8])
	if total < 8 || uint64(total) > uint64(len(data)) {
		// A truncated prefix (header-only probe) may declare more
		// than the bytes we were given; walk what we have but
		// report the declared total faithfully.
		if total < 8 {
			return ICNSInfo{}, false
		}
	}
	info := ICNSInfo{TotalSize: total}
	limit := uint64(total)
	if limit > uint64(len(data)) {
		limit = uint64(len(data))
	}
	for off := uint64(8); off+8 <= limit; {
		size := binary.BigEndian.Uint32(data[off+4 : off+8])
		if size < 8 || off+uint64(size) > limit {
			return ICNSInfo{}, false
		}
		info.Entries = append(info.Entries, ICNSEntry{
			Type: string(data[off : off+4]),
			Size: size,
		})
		off += uint64(size)
	}
	if len(info.Entries) == 0 {
		return ICNSInfo{}, false
	}
	return info, true
}

// KindOfExt maps a file extension to a Kind (case-insensitive).
func KindOfExt(path string) Kind {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".rpa":
		return KindRPA
	case ".icns":
		return KindICNS
	case ".rpy", ".rpym":
		return KindRenPyScript
	case ".rpyc", ".rpymc":
		return KindRenPyCompiled
	}
	return KindUnknown
}

// Result is the outcome of probing one file.
type Result struct {
	Kind  Kind
	RPA   *RPAInfo
	ICNS  *ICNSInfo
	Valid bool // magic/content matched the claimed kind
}

// ProbeFile reads only the head of path (bounded) and classifies it.
// Content wins over extension: a renamed .rpa with a valid header is
// still reported as RPA, and a fake .rpa without the header is not.
func ProbeFile(path string) Result {
	extKind := KindOfExt(path)
	if extKind != KindRPA && extKind != KindICNS {
		if extKind == KindRenPyScript || extKind == KindRenPyCompiled {
			return Result{Kind: extKind, Valid: true}
		}
		// Unknown extension: still sniff the head for RPA/ICNS magic.
	}
	f, err := os.Open(path) //nolint:gosec // path is the caller's target
	if err != nil {
		return Result{Kind: extKind}
	}
	defer f.Close()

	head := make([]byte, 64<<10)
	n, _ := readHead(f, head)
	head = head[:n]

	if info, ok := ParseRPAHeader(head); ok {
		return Result{Kind: KindRPA, RPA: &info, Valid: true}
	}
	if info, ok := ParseICNS(head); ok {
		return Result{Kind: KindICNS, ICNS: &info, Valid: true}
	}
	if len(head) >= 4 && string(head[:4]) == "icns" {
		// Header-only probe cut an entry short: report kind, not valid.
		return Result{Kind: KindICNS}
	}
	return Result{Kind: extKind}
}

func readHead(f *os.File, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := f.Read(buf[total:])
		total += n
		if err != nil {
			return total, nil // EOF is fine; caller uses what we have
		}
	}
	return total, nil
}

// Project is the Ren'Py detection summary for a directory tree.
type Project struct {
	IsRenPy   bool
	Evidence  []string        // human-readable clues, e.g. "renpy/ directory"
	RPAFiles  []string        // paths of .rpa archives found (bounded)
	Counts    map[Kind]int    // artifacts by kind
	Icons     []string        // .icns files found (e.g. inside a .app bundle)
	Truncated bool            // walk stopped early (file budget)
}

// IsRenPyProjectDir is a cheap top-level probe (no full walk): a
// renpy/ engine directory, or a game/ directory holding .rpa archives,
// or .rpy/.rpyc scripts at the top level.
func IsRenPyProjectDir(root string) bool {
	if st, err := os.Stat(filepath.Join(root, "renpy")); err == nil && st.IsDir() {
		return true
	}
	entries, err := os.ReadDir(filepath.Join(root, "game"))
	if err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".rpa") {
				return true
			}
		}
	}
	if entries, err := os.ReadDir(root); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			switch strings.ToLower(filepath.Ext(e.Name())) {
			case ".rpy", ".rpyc", ".rpym", ".rpymc", ".rpa":
				return true
			}
		}
	}
	return false
}

const maxProjectFiles = 20000

// DetectProject inspects root (a game folder) for Ren'Py signs:
// a renpy/ engine directory, game/*.rpa archives, .rpy/.rpyc scripts,
// or a launcher script mentioning renpy. It never extracts archives.
func DetectProject(root string) Project {
	p := Project{Counts: map[Kind]int{}}
	seenEvidence := map[string]bool{}
	addEvidence := func(s string) {
		if !seenEvidence[s] {
			seenEvidence[s] = true
			p.Evidence = append(p.Evidence, s)
		}
	}
	if st, err := os.Stat(filepath.Join(root, "renpy")); err == nil && st.IsDir() {
		addEvidence("renpy/ engine directory")
	}
	visited := 0
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		visited++
		if visited > maxProjectFiles {
			p.Truncated = true
			return filepath.SkipAll
		}
		if d.IsDir() {
			// .app bundles (macOS) hold the icon; keep walking into them
			// but skip huge asset trees that cannot change the verdict.
			return nil
		}
		kind := KindOfExt(path)
		if kind == KindUnknown {
			return nil
		}
		p.Counts[kind]++
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			rel = path
		}
		switch kind {
		case KindRPA:
			addEvidence(".rpa Ren'Py archive(s) in game data")
			if len(p.RPAFiles) < 64 {
				p.RPAFiles = append(p.RPAFiles, rel)
			}
		case KindICNS:
			if len(p.Icons) < 16 {
				p.Icons = append(p.Icons, rel)
			}
		case KindRenPyScript:
			addEvidence(".rpy script(s)")
		case KindRenPyCompiled:
			addEvidence(".rpyc compiled script(s)")
		}
		return nil
	})
	// Launcher clue: a top-level .py that boots the renpy module.
	if entries, err := os.ReadDir(root); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".py") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(root, e.Name())) //nolint:gosec // bounded below
			if err != nil {
				continue
			}
			if len(data) > 64<<10 {
				data = data[:64<<10]
			}
			if bytes.Contains(data, []byte("renpy")) {
				addEvidence("launcher script imports/boots renpy")
				break
			}
		}
	}
	p.IsRenPy = len(p.Evidence) >= 2 ||
		seenEvidence["renpy/ engine directory"] ||
		seenEvidence[".rpa Ren'Py archive(s) in game data"]
	return p
}
