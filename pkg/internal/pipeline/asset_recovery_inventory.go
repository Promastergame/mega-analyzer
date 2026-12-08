package pipeline

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var errEmbeddedAssetInventoryBudget = errors.New("embedded asset priority inventory budget exceeded")

// walkRecoveryAssets applies the existing file/byte recovery budgets after a
// cheap deterministic inventory. Lexical ZIP order must not let 64 SDK images
// consume every slot before a nested opaque or executable asset is inspected.
func walkRecoveryAssets(root string, visit fs.WalkDirFunc) error {
	type candidate struct {
		path     string
		entry    fs.DirEntry
		priority int
	}
	const inventoryLimit = 4096
	var candidates []candidate
	var inventoryIssue string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return visit(path, entry, err)
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		if len(candidates) >= inventoryLimit {
			inventoryIssue = path
			return filepath.SkipAll
		}
		priority := 2
		ext := strings.ToLower(filepath.Ext(path))
		if ext == "" || ext == ".bin" || ext == ".dat" || ext == ".pak" {
			priority = 1
		}
		file, openErr := os.Open(path)
		if openErr == nil {
			var head [16]byte
			n, _ := io.ReadFull(file, head[:])
			_ = file.Close()
			prefix := head[:n]
			switch {
			case bytes.HasPrefix(prefix, []byte("dex\n")), bytes.HasPrefix(prefix, []byte("dey\n")), bytes.HasPrefix(prefix, []byte("\x7fELF")), bytes.HasPrefix(prefix, []byte("PK\x03\x04")), bytes.HasPrefix(prefix, []byte{0x1f, 0x8b}):
				priority = 0
			case len(prefix) >= 2 && looksLikeZlib(prefix[0], prefix[1]):
				priority = 0
			case hasKnownMagic(prefix):
				priority = 3
			}
		}
		candidates = append(candidates, candidate{path, entry, priority})
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].priority != candidates[j].priority {
			return candidates[i].priority < candidates[j].priority
		}
		return candidates[i].path < candidates[j].path
	})
	for _, candidate := range candidates {
		if err := visit(candidate.path, candidate.entry, nil); err != nil {
			if err == filepath.SkipAll {
				return nil
			}
			return err
		}
	}
	if inventoryIssue != "" {
		return visit(inventoryIssue, nil, errEmbeddedAssetInventoryBudget)
	}
	return nil
}
