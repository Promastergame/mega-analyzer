package dataflow

import (
	"context"
	"io/fs"
	"mega-analyzer/pkg/internal/parser"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The external corpus is optional; synthetic regressions cover the same
// invariants without committing malware or generated smali to the repository.
func TestVeltrixSmaliCorpusDataflow(t *testing.T) {
	root := os.Getenv("MEGA_ANALYZER_VELTRIX_SMALI_DIR")
	if root == "" {
		t.Skip("set MEGA_ANALYZER_VELTRIX_SMALI_DIR to the extracted sample smali directory")
	}
	c := DefaultConfig()
	c.AppPackage = "com.veltrix.documents"
	p := NewProgram(c)
	classes := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".smali") {
			return err
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		parsed := parser.NewSmaliParser(string(body))
		class, err := parsed.Parse()
		if err != nil {
			return err
		}
		for i := range class.Methods {
			m := &class.Methods[i]
			m.Body = parsed.Lines()[m.LineStart-1 : m.LineEnd]
		}
		p.AddClass(path, class)
		classes++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r := p.Analyze(context.Background())
	if classes == 0 || r.Stats.MethodsAnalyzed == 0 {
		t.Fatal("corpus did not load any method bodies")
	}
	if r.Stats.LimitReached || r.Stats.CFGIncompleteMethods != 0 {
		t.Fatalf("corpus analysis incomplete: %+v", r.Stats)
	}
	if !hasCategory(r, "malware_sms_relay") {
		t.Fatalf("FCM-triggered SMS relay lost: %+v", r.Findings)
	}
	if hasCategory(r, "intent_redirection") || hasCategory(r, "webview_injection") {
		t.Fatalf("fixed own service or government portal classified as injection: %+v", r.Findings)
	}
	t.Logf("classes=%d methods=%d sinks=%d slice_steps=%d truncated=%d findings=%d", classes, r.Stats.MethodsAnalyzed, r.Stats.SinksVisited, r.Stats.SliceSteps, r.Stats.SlicesTruncated, len(r.Findings))
}
