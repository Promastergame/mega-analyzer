package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func appExportFixture() *types.AnalysisResult {
	class := func() *types.SmaliClass {
		return &types.SmaliClass{
			Name:   "Lcom/example/A;",
			Fields: []types.SmaliField{{Name: "TAG", Type: "Ljava/lang/String;"}},
			Methods: []types.SmaliMethod{{
				Name:       "run",
				ReturnType: "V",
				Body:       []string{`const-string v0, "http://c2.example/"`, "return-void"},
				Instructions: []types.Instruction{
					{Opcode: "const-string", Raw: `const-string v0, "http://c2.example/"`},
				},
				Invokes:          []types.Invoke{{Class: "Ljava/lang/Runtime;", Method: "exec"}},
				StringConsts:     []types.StringConstant{{Register: "v0", Value: "http://c2.example/"}},
				SuspicionReasons: []string{"runtime exec"},
			}},
		}
	}
	return &types.AnalysisResult{
		Files: map[string]*types.FileAnalysis{
			"smali/com/example/A.smali":   {Path: "smali/com/example/A.smali", IsAppCode: true, SmaliClass: class()},
			"smali/androidx/core/B.smali": {Path: "smali/androidx/core/B.smali", IsLibrary: true, SmaliClass: class()},
		},
	}
}

func decodeExport(t *testing.T, buf *bytes.Buffer) map[string]types.FileAnalysis {
	t.Helper()
	var result types.AnalysisResult
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	files := make(map[string]types.FileAnalysis, len(result.Files))
	for path, file := range result.Files {
		files[path] = *file
	}
	return files
}

// TestJSONBodiesAppKeepsAppCodeSlimsLibraries locks the -json-export=app
// policy: application classes keep their bodies, library classes keep method
// signatures, and the shared result survives the export untouched.
func TestJSONBodiesAppKeepsAppCodeSlimsLibraries(t *testing.T) {
	result := appExportFixture()

	var app bytes.Buffer
	if err := NewJSONReporter(result).WithBodies(JSONBodiesApp).GenerateStream(&app); err != nil {
		t.Fatal(err)
	}
	files := decodeExport(t, &app)

	appMethod := files["smali/com/example/A.smali"].SmaliClass.Methods[0]
	if len(appMethod.Body) != 2 || len(appMethod.Instructions) != 1 || len(appMethod.Invokes) != 1 {
		t.Errorf("application class lost its bodies: %+v", appMethod)
	}
	library := files["smali/androidx/core/B.smali"].SmaliClass
	if library == nil || len(library.Methods) != 1 || len(library.Fields) != 1 {
		t.Fatalf("library class must keep its structure: %+v", library)
	}
	signature := library.Methods[0]
	if signature.Name != "run" || signature.ReturnType != "V" || len(signature.SuspicionReasons) != 1 {
		t.Errorf("library method lost its signature: %+v", signature)
	}
	if signature.Body != nil || signature.Instructions != nil || signature.Invokes != nil || signature.StringConsts != nil {
		t.Errorf("library method kept body-derived data: %+v", signature)
	}

	// The export must not slim the caller's result along the way.
	source := result.Files["smali/androidx/core/B.smali"].SmaliClass.Methods[0]
	if len(source.Body) != 2 || len(source.Instructions) != 1 || len(source.Invokes) != 1 {
		t.Errorf("export mutated the caller's result: %+v", source)
	}
}

// TestJSONBodiesFullRestoresEverything covers the compat shim: -json-compact
// off and the bare reporter both mean the complete dump.
func TestJSONBodiesFullRestoresEverything(t *testing.T) {
	for name, reporter := range map[string]*JSONReporter{
		"compact disabled": NewJSONReporter(appExportFixture()).WithCompact(false),
		"bare reporter":    NewJSONReporter(appExportFixture()),
		"explicit full":    NewJSONReporter(appExportFixture()).WithBodies(JSONBodiesFull),
	} {
		var buf bytes.Buffer
		if err := reporter.GenerateStream(&buf); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		method := decodeExport(t, &buf)["smali/androidx/core/B.smali"].SmaliClass.Methods[0]
		if len(method.Body) != 2 || len(method.Instructions) != 1 || len(method.Invokes) != 1 {
			t.Errorf("%s: library method lost its body: %+v", name, method)
		}
	}
	if NewJSONReporter(nil).WithCompact(true).bodies != JSONBodiesCompact {
		t.Error("-json-compact must select the compact export")
	}
}
