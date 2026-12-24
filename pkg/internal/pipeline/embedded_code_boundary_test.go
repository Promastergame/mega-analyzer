package pipeline

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/types"
)

func TestOriginalDEXRecoveryIndexSkipsAlreadyScannedSDKText(t *testing.T) {
	const sample = "../../../viruses/7166d58431e89d7db1ba039acf2d6d89834a331f2af08c38b23eb692f7f465dc.apk"
	z, err := zip.OpenReader(sample)
	if os.IsNotExist(err) {
		t.Skip("local APK fixture is unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	classifier := filter.NewFilter()
	classifier.SetAppPackage("com.veltrix.documents")
	app := false
	for _, source := range []string{"classes.dex", "classes3.dex"} {
		f, err := z.Open(source)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		index, err := newEmbeddedDEXIndexScope(context.Background(), data, source, false, true, classifier)
		if err != nil {
			t.Fatalf("SDK text exhausted application recovery budget: %v", err)
		}
		for _, unit := range index.classes {
			if unit.signaturesOnly || unit.class.IsLibrary {
				t.Fatalf("original SDK class redundantly indexed: %s", unit.path)
			}
			app = app || strings.Contains(unit.class.Name, "ChallanWebActivity")
		}
		if _, err := newEmbeddedDEXIndex(context.Background(), data, "assets/nested.dex", false, classifier); err == nil || !strings.Contains(err.Error(), "class budget") {
			t.Fatalf("nested untrusted payload budget changed: %v", err)
		}
	}
	if !app {
		t.Fatal("application class omitted from recovery index")
	}
}

func TestOriginalDEXRecoveryScopeDoesNotRelaxNestedPayloadBudget(t *testing.T) {
	const sample = "../../../viruses/ecdd92123fbe0f566c88b94965e26203c9fd99ef62c9316beede94f212cd0c25.apk"
	if _, err := os.Stat(sample); err != nil {
		t.Skip("local APK fixture is unavailable")
	}
	z, err := zip.OpenReader(sample)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	f, err := z.Open("classes.dex")
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := newEmbeddedDEXIndex(ctx, data, "assets/nested.dex", false); err == nil || !strings.Contains(err.Error(), "class budget") {
		t.Fatalf("untrusted nested class limit changed: %v", err)
	}
	index, err := newEmbeddedDEXIndexScope(ctx, data, "classes.dex", false, true)
	if err != nil {
		t.Fatalf("original source index still fails: %v", err)
	}
	total := int(binary.LittleEndian.Uint32(data[96:100]))
	if got := len(index.classes); got != total-3434 {
		t.Fatalf("omitted more than proven padding: total=%d indexed=%d", total, got)
	}
	for _, unit := range index.bundle.Classes {
		if unit.TrivialPadding {
			t.Fatal("redundant padding text retained by recovery index")
		}
	}
}

func TestEmbeddedDEXMalformedInputDoesNotPanic(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("dex\n035\x00"), embeddedTestDEX()[:111]} {
		if index, err := newEmbeddedDEXIndex(context.Background(), data, "malformed.dex", false); err == nil || index != nil {
			t.Fatal("malformed DEX admitted")
		}
	}
	data := make([]byte, 112+32*(embeddedCodeMaxClasses+1))
	copy(data, embeddedTestDEX()[:112])
	binary.LittleEndian.PutUint32(data[96:100], embeddedCodeMaxClasses+1)
	binary.LittleEndian.PutUint32(data[100:104], 112)
	embeddedResealTestDEX(data)
	if index, err := newEmbeddedDEXIndex(context.Background(), data, "oversized.dex", false); err == nil || !strings.Contains(err.Error(), "class budget") || index != nil {
		t.Fatal("class budget ignored")
	}
	data = embeddedTestDEX()
	binary.LittleEndian.PutUint32(data[56:60], 1)
	binary.LittleEndian.PutUint32(data[60:64], uint32(len(data)-2))
	embeddedResealTestDEX(data)
	if index, err := newEmbeddedDEXIndex(context.Background(), data, "bad-table.dex", false); err == nil || index != nil {
		t.Fatal("out-of-bounds string table admitted")
	}
}

func TestEmbeddedOutputDoesNotOverwriteFilesOrFollowSymlinks(t *testing.T) {
	root := t.TempDir()
	dir, err := embeddedOutputDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "sample.dex")
	if err := writeEmbeddedCodeFile(file, []byte("original")); err != nil {
		t.Fatal(err)
	}
	if err := writeEmbeddedCodeFile(file, []byte("original")); err != nil {
		t.Fatal("identical artifact cannot be reused")
	}
	if err := writeEmbeddedCodeFile(file, []byte("replacement")); err == nil {
		t.Fatal("existing file overwritten")
	}
	data, _ := os.ReadFile(file)
	if !bytes.Equal(data, []byte("original")) {
		t.Fatal("original output modified")
	}
	link := filepath.Join(dir, "link.dex")
	if err := os.Symlink(file, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := writeEmbeddedCodeFile(link, []byte("replacement")); err == nil {
		t.Fatal("output symlink followed")
	}
	if _, err := readEmbeddedCodeFile(link, 1024); err == nil {
		t.Fatal("input symlink followed")
	}
	linkedRoot := t.TempDir()
	if err := os.Symlink(dir, filepath.Join(linkedRoot, "recovered_code")); err != nil {
		t.Fatal(err)
	}
	if _, err := embeddedOutputDirectory(linkedRoot); err == nil {
		t.Fatal("output directory symlink followed")
	}
}

func TestEmbeddedRecoveryIssueCountsUniqueSources(t *testing.T) {
	p := &Pipeline{result: types.NewAnalysisResult("shell.apk")}
	p.recordCodeRecoveryIssue("classes.dex", "bad payload", false)
	p.recordCodeRecoveryIssue("classes.dex", "step budget", true)
	p.recordCodeRecoveryIssue("classes.dex", "step budget", true)
	if p.result.CodeRecovery.UnresolvedSources != 1 || p.result.CodeRecovery.Budgeted != 1 || len(p.result.CodeRecovery.Issues) != 2 {
		t.Fatalf("duplicate issues inflated recovery counts: %+v", p.result.CodeRecovery)
	}
}

func TestEmbeddedReplacementPreservesPrecisionAndCounts(t *testing.T) {
	p := &Pipeline{result: types.NewAnalysisResult("shell.apk"), stats: NewPipelineStats()}
	path := "smali/test/Constants.smali"
	old := types.NewFileAnalysis(path, types.FileTypeDex, 512)
	old.IsAppCode = true
	old.Matches = []types.Match{newMatch(types.CategoryMalware, path, 1, "credential_capture", "credential_capture", true)}
	p.collectResult(old)
	replacement := types.NewFileAnalysis(path, types.FileTypeDex, 512)
	replacement.IsAppCode = true
	replacement.Matches = []types.Match{
		newMatch(types.CategoryMalware, path, 1, "credential_capture", "credential_capture", false),
		newMatch(types.CategoryCustomKeyword, path, 2, "ads", "ads", false),
	}
	replacement.Matches[1].Context = "loads"
	p.replaceEmbeddedAnalysis(replacement)
	if len(replacement.Matches) != 1 || p.result.Stats.TotalMatches != 1 || p.result.Stats.CriticalMatches != 0 || p.stats.AnalysisUnits.Load() != 1 || p.stats.FindingsBearing.Load() != 1 || p.result.FilesByType[types.FileTypeDex] != 1 {
		t.Fatalf("replacement bypassed precision or double-counted a root class: matches=%+v stats=%+v", replacement.Matches, p.result.Stats)
	}
}
