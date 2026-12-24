package dataflow

import (
	"reflect"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func preparedTestClass(body ...string) *types.SmaliClass {
	return &types.SmaliClass{
		Name: "com.example.Source", SuperClass: "java.lang.Object", Interfaces: []string{"java.lang.Runnable"},
		Methods: []types.SmaliMethod{
			{Name: "run", Params: "()", ReturnType: "V", Access: types.AccessPublic, Body: body, LineStart: 3},
			{Name: "noop", Params: "()", ReturnType: "V", Access: types.AccessPublic},
			{Name: "nativeCall", Params: "()", ReturnType: "V", Access: types.AccessNative},
		},
	}
}

// A class prepared on a worker thread and committed afterwards must land in
// the program exactly as it would through AddClass, including the
// first-path-wins and ambiguity rules for a signature seen twice.
func TestPreparedClassCommitsLikeAddClass(t *testing.T) {
	first := preparedTestClass("    const-string v0, \"first\"", "    return-void")
	second := preparedTestClass("    const-string v0, \"second\"", "    return-void")
	blank := &types.SmaliClass{Name: "", Methods: first.Methods}

	direct := NewProgram(Config{})
	direct.AddClass("smali/com/example/Source.smali", first)
	direct.AddClass("recovered/0.dex#code/com/example/Source.smali", second)
	direct.AddClass("ignored.smali", blank)
	direct.AddClass("nil.smali", nil)

	inputs := []struct {
		path  string
		class *types.SmaliClass
	}{
		{"smali/com/example/Source.smali", first},
		{"recovered/0.dex#code/com/example/Source.smali", second},
		{"ignored.smali", blank},
		{"nil.smali", nil},
	}
	prepared := make([]PreparedClass, len(inputs))
	for i, input := range inputs {
		prepared[i] = PrepareClass(input.path, input.class)
	}
	deferred := NewProgram(Config{})
	// Preparation is per class; the program only sees the commit order.
	for _, class := range prepared {
		deferred.AddPreparedClass(class)
	}

	run, ambiguous := 0, false
	for signature, method := range direct.methods {
		if strings.HasPrefix(signature, "Lcom/example/Source;->run(") {
			run++
			ambiguous = method.SourceAmbiguous
		}
	}
	if len(direct.methods) != 2 || run != 1 || !ambiguous {
		t.Fatalf("fixture must produce one ambiguous body and one native method, got %d methods (run bodies %d, ambiguous %v)", len(direct.methods), run, ambiguous)
	}
	if !reflect.DeepEqual(deferred.methods, direct.methods) || !reflect.DeepEqual(deferred.classes, direct.classes) {
		t.Fatal("prepared classes were committed differently from AddClass")
	}
}
