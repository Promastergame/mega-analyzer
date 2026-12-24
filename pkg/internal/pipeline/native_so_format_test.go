package pipeline

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestNativeSOFormatSurvivesFullPipelineAndFindingRefresh(t *testing.T) {
	root := t.TempDir()
	member := filepath.Join("assets", "shield", "apk.shield-v1.pro.so")
	if err := os.MkdirAll(filepath.Dir(filepath.Join(root, member)), 0700); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 8192)
	for i := range data {
		data[i] = byte(i)
	}
	if err := os.WriteFile(filepath.Join(root, member), data, 0600); err != nil {
		t.Fatal(err)
	}
	p, err := NewPipeline(leanPipelineConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	for pass := 0; pass < 2; pass++ {
		count := 0
		for _, item := range result.Findings {
			if item.RuleID == nativeSOFormatRule {
				count++
				if item.Kind != finding.KindInventory || item.Severity != "info" || len(item.Locations) != 1 || item.Locations[0].File != filepath.ToSlash(member) {
					t.Fatalf("non-ELF asset acquired an unsupported verdict or lost its member identity: %+v", item)
				}
			}
		}
		if count != 1 {
			t.Fatalf("non-ELF asset finding lost or duplicated on pass %d: %+v", pass, result.Findings)
		}
		RefreshTypedFindings(result)
	}
}

func TestNativeSOFormatRetainsNonELFAssetsAndEntropy(t *testing.T) {
	data := make([]byte, 8192)
	for i := range data {
		data[i] = byte(i)
	}
	for _, member := range []string{"assets/shield/apk.shield-v1.pro.so", "assets/libKwProtectSDK.so", `assets\deep\libKwProtectSDK.SO`, "lib/arm64-v8a/libhidden.so"} {
		file := &types.FileAnalysis{Path: member, Type: classifyFile(member)}
		if file.Type != types.FileTypeNative {
			t.Fatalf("shared object outside lib/ was not classified as native: %s", member)
		}
		inspectELFReadOnlyData(data, file)
		if len(file.Matches) != 1 || file.Matches[0].Metadata["rule_id"] != nativeSOFormatRule {
			t.Fatalf("non-ELF shared object silently omitted: %+v", file.Matches)
		}
		item := typedFindingFromMatch(file.Matches[0], "")
		if item.Kind != finding.KindInventory || item.Severity != "info" || !strings.Contains(item.Description, "high entropy") ||
			len(item.Evidence) != 1 || item.Evidence[0].Location.File != member || !strings.Contains(item.Evidence[0].Snippet, "entropy=8.000/8") ||
			item.Explanation == nil || len(item.Explanation.Limitations) == 0 {
			t.Fatalf("format/entropy evidence acquired an unsupported verdict or lost its path: %+v", item)
		}
	}
}

func TestNativeSOFormatDoesNotMistakeELFOrUnrelatedAssetsForDecoys(t *testing.T) {
	for _, tc := range []struct {
		member string
		data   []byte
	}{
		{"assets/shield/apk.shield-v1.pro.so", keyGetterELFFixture()},
		{"assets/data.bin", []byte("ordinary data")},
	} {
		file := &types.FileAnalysis{Path: tc.member, Type: types.FileTypeNative}
		inspectSharedObjectFormat(tc.data, file)
		if len(file.Matches) != 0 {
			t.Fatalf("ELF or unrelated resource was reported as a non-ELF .so: %+v", file.Matches)
		}
	}
	for _, data := range [][]byte{nil, []byte("\x7fEL"), bytes.Repeat([]byte{0}, 8192)} {
		file := &types.FileAnalysis{Path: "assets/empty.so", Type: types.FileTypeNative}
		inspectSharedObjectFormat(data, file)
		if len(file.Matches) != 1 || strings.Contains(file.Matches[0].Context, "high entropy") {
			t.Fatalf("short/low-entropy content was omitted or called high entropy: %+v", file.Matches)
		}
	}
}

func TestNativeSOFormatDisclosesBoundedEntropyCoverage(t *testing.T) {
	file := &types.FileAnalysis{Path: "assets/large.so", Type: types.FileTypeNative}
	inspectSharedObjectFormat(make([]byte, (1<<20)+1), file)
	if len(file.Matches) != 1 || !strings.Contains(file.Matches[0].Evidence[0].Snippet, "measured_bytes=1048576; entropy_coverage=prefix only") {
		t.Fatalf("entropy sample represented as full coverage: %+v", file.Matches)
	}
}
