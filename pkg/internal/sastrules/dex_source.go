package sastrules

import (
	"archive/zip"
	"context"
	"fmt"
	"io/fs"
	"mega-analyzer/pkg/internal/apkloader"
	"os"
	"path/filepath"
	"strings"
)

func isDEXPath(path string) bool { return strings.HasSuffix(strings.ToLower(path), ".dex") }
func sastFileLimit(path string) int64 {
	if isDEXPath(path) {
		return 16 << 20
	}
	return 8 << 20
}

// scanInput decodes DEX before evaluating text rules. Raw DEX string pools
// combine unrelated classes and must never be interpreted as one source file.
func (e *Engine) scanInput(file string, data []byte, sourceClasses map[string]bool) ([]Match, bool, int, error) {
	return e.scanInputContext(context.Background(), file, data, sourceClasses)
}

func (e *Engine) scanInputContext(ctx context.Context, file string, data []byte, sourceClasses map[string]bool) ([]Match, bool, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, 0, err
	}
	if int64(len(data)) > sastFileLimit(file) {
		return nil, false, 0, fmt.Errorf("%s: SAST input exceeds resource limit", file)
	}
	if !isDEXPath(file) {
		if !interestingPath(file) {
			return nil, false, 0, nil
		}
		matches, err := e.scanFileContext(ctx, file, data)
		return matches, true, 0, err
	}
	parser, err := apkloader.ParseDEXLazy(ctx, data)
	if err != nil {
		return nil, false, 0, fmt.Errorf("%s: DEX source recovery failed: %w", file, err)
	}
	defer parser.Close()
	classCount := len(parser.GetClasses())
	var matches []Match
	// Keep complete class IR and the same rules/source coordinates, but release
	// each lazy method body after its class has been scanned. Several DEX files
	// can arrive concurrently; eager code parsing retained all their method
	// bodies until the slowest rule evaluation finished.
	err = parser.WalkClassIRBytes(ctx, func(className string, ir []byte) error {
		if sourceClasses[className] {
			return nil
		}
		path := file + "!/smali/" + strings.TrimSuffix(strings.TrimPrefix(className, "L"), ";") + ".smali"
		hits, err := e.scanFileContext(ctx, path, ir)
		matches = append(matches, hits...)
		return err
	})
	if err != nil {
		return matches, true, classCount, fmt.Errorf("%s: DEX source recovery interrupted: %w", file, err)
	}
	return matches, true, classCount, nil
}

// sourceClassPaths identifies existing smali classes so partial decoded trees
// suppress only their matching DEX classes, rather than all remaining DEX code.
func sourceClassPaths(target string) map[string]bool {
	return sourceClassPathsContext(context.Background(), target)
}

func sourceClassPathsContext(ctx context.Context, target string) map[string]bool {
	classes := map[string]bool{}
	add := func(name string) {
		name = filepath.ToSlash(name)
		if !strings.HasSuffix(strings.ToLower(name), ".smali") {
			return
		}
		parts := strings.Split(name, "/")
		for i, part := range parts {
			if part == "smali" || strings.HasPrefix(part, "smali_classes") {
				classes["L"+strings.TrimSuffix(strings.Join(parts[i+1:], "/"), ".smali")+";"] = true
				return
			}
		}
	}
	info, err := os.Stat(target)
	if err != nil {
		return classes
	}
	if !info.IsDir() {
		archive, err := zip.OpenReader(target)
		if err != nil {
			return classes
		}
		defer archive.Close()
		for _, entry := range archive.File {
			if ctx.Err() != nil {
				return classes
			}
			add(entry.Name)
		}
		return classes
	}
	_ = filepath.WalkDir(target, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || d == nil {
			return nil
		}
		if !d.IsDir() {
			relative, err := filepath.Rel(target, path)
			if err == nil {
				add(relative)
			}
		}
		return nil
	})
	return classes
}
