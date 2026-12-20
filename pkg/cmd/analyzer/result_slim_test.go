package main

import (
	"io/fs"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

func TestReleaseMethodBodiesPreservesVersionAddressClassification(t *testing.T) {
	const code = `.class public Lsdk/Version;
.super Ljava/lang/Object;
.method public getSdkVersion()Ljava/lang/String;
.registers 1
const-string v0, "7.3.0.5"
return-object v0
.end method
.method public connect()V
.registers 1
const-string v0, "203.0.113.42"
invoke-static {v0}, Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;
return-void
.end method`
	class, err := parser.NewSmaliParser(code).Parse()
	if err != nil {
		t.Fatal(err)
	}
	r := types.NewAnalysisResult("fixture.apk")
	r.Files["Version.smali"] = &types.FileAnalysis{Path: "Version.smali", SmaliClass: class}
	releaseMethodBodies(r, nil)
	if len(class.Methods[0].Instructions) != 0 || !class.Methods[0].StringConsts[0].Flags.IsMetadataAddress() {
		t.Fatal("version classification was lost while slimming instructions")
	}
	if class.Methods[1].StringConsts[0].Flags.IsMetadataAddress() {
		t.Fatal("a concrete address was classified as version metadata")
	}
}

func releasedBodiesFixture() *types.AnalysisResult {
	result := types.NewAnalysisResult("/tmp/released.apk")
	class := func() *types.SmaliClass {
		return &types.SmaliClass{
			Name:      "Lcom/example/A;",
			IsAppCode: true,
			Methods: []types.SmaliMethod{{
				Name:       "collect",
				ReturnType: "V",
				Body: []string{
					`const-string v0, "http://c2.example/collect"`,
					"invoke-static {v0}, Ljava/net/URL;-><init>(Ljava/lang/String;)V",
					"return-void",
				},
				Instructions: []types.Instruction{{Opcode: "const-string", Raw: `const-string v0, "http://c2.example/collect"`}},
				Invokes:      []types.Invoke{{Class: "Ljava/net/URL;", Method: "<init>"}},
				StringConsts: []types.StringConstant{{Register: "v0", Value: "http://c2.example/collect"}},
			}},
		}
	}
	app := &types.FileAnalysis{
		Path: "smali/com/example/A.smali", RelPath: "smali/com/example/A.smali",
		Type: types.FileTypeSmali, Size: 120, IsAppCode: true, SmaliClass: class(),
		Matches: []types.Match{{
			SourceLocation: types.SourceLocation{Line: 2},
			Categorized:    types.Categorized{Category: types.CategoryNetwork},
			Text:           `const-string v0, "http://c2.example/collect"`,
			Pattern:        "c2\\.example",
			Context:        `const-string v0, "http://c2.example/collect"`,
			MethodName:     "collect", ClassName: "Lcom/example/A;",
			Severity: types.SeverityHigh,
		}},
		NetworkReferences: []types.NetworkReference{{URL: "http://c2.example/collect", Line: 2, Source: "smali"}},
	}
	library := &types.FileAnalysis{
		Path: "smali/androidx/core/B.smali", RelPath: "smali/androidx/core/B.smali",
		Type: types.FileTypeSmali, Size: 40, IsLibrary: true, SmaliClass: class(),
	}
	// A fixed timestamp: the exporters copy it into several files, and two
	// report sets must differ only by what the release changes.
	result.Timestamp = time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC)
	result.Files[app.Path], result.Files[library.Path] = app, library
	result.Stats.AnalyzedFiles = 2
	result.Stats.TotalMatches = 1
	return result
}

func exportReportSet(t *testing.T, dir string, generate func(*types.AnalysisResult, string) error) map[string]string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := generate(releasedBodiesFixture(), dir); err != nil {
		t.Fatalf("generate reports: %v", err)
	}
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(strings.TrimPrefix(path, dir))] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// The default run releases parsed method bodies right before the exporters
// run. Reports carry their own evidence, so a report set rendered from the
// released result must be byte-identical to one rendered with the bodies.
func TestReportsDoNotReadReleasedMethodBodies(t *testing.T) {
	defaultSet := func(result *types.AnalysisResult, dir string) error {
		registry := NewGeneratorRegistry(result, report.MarkdownOptions{})
		registry.DisableJSON()
		if err := registry.GenerateAll(dir, nil); err != nil {
			return err
		}
		return report.NewSARIFReporter(result).Generate(dir)
	}
	appSet := func(result *types.AnalysisResult, dir string) error {
		registry := NewGeneratorRegistry(result, report.MarkdownOptions{})
		registry.DisableHTML()
		registry.WithJSONBodies(report.JSONBodiesApp)
		return registry.GenerateAll(dir, nil)
	}
	compactSet := func(result *types.AnalysisResult, dir string) error {
		registry := NewGeneratorRegistry(result, report.MarkdownOptions{})
		registry.DisableHTML()
		registry.WithJSONBodies(report.JSONBodiesCompact)
		return registry.GenerateAll(dir, nil)
	}

	root := testutil.TempDir(t)
	before := exportReportSet(t, filepath.Join(root, "before"), defaultSet)
	if len(before) < 4 {
		t.Fatalf("report set is incomplete: %v", before)
	}
	if !strings.Contains(before["/REPORT.md"], "com/example/A.smali") {
		t.Fatalf("fixture produced no finding; the comparison below would be vacuous\nfiles: %v\n%s", keysOf(before), before["/REPORT.md"])
	}

	// The same release the CLI applies per JSON mode.
	withRelease := func(mode string, drop func(*types.FileAnalysis) bool) func(*types.AnalysisResult, string) error {
		return func(result *types.AnalysisResult, dir string) error {
			releaseMethodBodies(result, drop)
			switch mode {
			case "app":
				return appSet(result, dir)
			case "compact":
				return compactSet(result, dir)
			default:
				return defaultSet(result, dir)
			}
		}
	}
	appCodeOnly := func(file *types.FileAnalysis) bool { return !file.IsAppCode }

	if after := exportReportSet(t, filepath.Join(root, "after"), withRelease("", nil)); !sameReportSet(before, after) {
		t.Errorf("default report set changed after releasing method bodies:\n%s", reportSetDiff(before, after))
	}
	// The app and compact sets are Markdown + JSON; analysis.json differs by
	// design, every other file must not.
	if after := exportReportSet(t, filepath.Join(root, "after-app"), withRelease("app", appCodeOnly)); !sameReportSet(before, after, "/analysis.json") {
		t.Errorf("Markdown changed after releasing library bodies (app export):\n%s", reportSetDiff(before, after, "/analysis.json"))
	}
	if after := exportReportSet(t, filepath.Join(root, "after-compact"), withRelease("compact", nil)); !sameReportSet(before, after, "/analysis.json") {
		t.Errorf("Markdown changed after releasing bodies (compact export):\n%s", reportSetDiff(before, after, "/analysis.json"))
	}
}

// sameReportSet compares the files present on both sides; missing files and
// the ignored names are reported by the caller's choice of set.
func sameReportSet(before, after map[string]string, ignore ...string) bool {
	compared := 0
	for name, content := range before {
		if slices.Contains(ignore, name) {
			continue
		}
		other, ok := after[name]
		if !ok {
			continue
		}
		if other != content {
			return false
		}
		compared++
	}
	if _, ok := after["/REPORT.md"]; !ok {
		return false
	}
	return compared > 0
}

func reportSetDiff(before, after map[string]string, ignore ...string) string {
	var lines []string
	for name, content := range before {
		if slices.Contains(ignore, name) {
			continue
		}
		other, ok := after[name]
		switch {
		case !ok:
			continue // a different exporter set, not a changed report
		case other != content:
			lines = append(lines, "changed: "+name)
		}
	}
	return strings.Join(lines, "\n")
}

func keysOf(files map[string]string) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func TestReleaseMethodBodiesKeepsStructure(t *testing.T) {
	result := releasedBodiesFixture()
	releaseMethodBodies(result, func(file *types.FileAnalysis) bool { return !file.IsAppCode })

	app := result.Files["smali/com/example/A.smali"].SmaliClass.Methods[0]
	if len(app.Body) != 3 || len(app.Instructions) != 1 {
		t.Errorf("application bodies were dropped in the app export: %+v", app)
	}
	library := result.Files["smali/androidx/core/B.smali"].SmaliClass.Methods[0]
	if library.Body != nil || library.Instructions != nil {
		t.Errorf("library bodies survived: %+v", library)
	}
	if library.Name != "collect" || len(library.Invokes) != 1 || len(library.StringConsts) != 1 {
		t.Errorf("release went beyond bodies: %+v", library)
	}
	releaseMethodBodies(nil, nil) // must not panic
}
