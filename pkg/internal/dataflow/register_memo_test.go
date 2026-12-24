package dataflow

import (
	"context"
	"sort"
	"testing"
)

func registerMemoState(p *Program) *sliceState {
	s := &sliceState{methods: p.methods, classes: p.classes, ctx: context.Background(), maxSteps: 10000, maxDepth: 48, maxSinkSteps: 4096, visited: make(map[string]struct{})}
	signatures := make([]string, 0, len(p.methods))
	for signature := range p.methods {
		signatures = append(signatures, signature)
	}
	sort.Strings(signatures)
	s.buildAuditIndexes(signatures, 0, Config{})
	return s
}

func TestRegisterMemoClonesMutableEvidence(t *testing.T) {
	p := NewProgram(DefaultConfig())
	addMethod(p, "Lapp/A;", "read", "Landroid/content/Intent;", "Ljava/lang/String;", true,
		`invoke-virtual {p0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`, `move-result-object v0`, `return-object v0`)
	s := registerMemoState(p)
	const signature = "Lapp/A;->read(Landroid/content/Intent;)Ljava/lang/String;"
	first := s.traceRegister(signature, 1, "v0", 0)
	if len(first) != 1 || len(first[0].steps) != 1 {
		t.Fatalf("source not traced: %+v", first)
	}
	first[0].steps[0].Type = "poisoned"
	first[0].sanitized = SanitizerHTML
	before := s.steps
	second := s.traceRegister(signature, 1, "v0", 0)
	if len(second) != 1 || second[0].steps[0].Type != "source" || second[0].sanitized != SanitizerNone || s.steps-before != 1 {
		t.Fatalf("cached evidence aliased caller data or was not reused: %+v", second)
	}
}

func TestRegisterMemoSeparatesSymbolicReturnScope(t *testing.T) {
	p := NewProgram(DefaultConfig())
	addMethod(p, "Lapp/Identity;", "copy", "Ljava/lang/String;", "Ljava/lang/String;", true, `return-object p0`)
	addMethod(p, "Lapp/Caller;", "read", "Landroid/content/Intent;", "V", true,
		`invoke-virtual {p0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`, `move-result-object v0`,
		`invoke-static {v0}, Lapp/Identity;->copy(Ljava/lang/String;)Ljava/lang/String;`, `return-void`)
	s := registerMemoState(p)
	const signature = "Lapp/Identity;->copy(Ljava/lang/String;)Ljava/lang/String;"
	s.returnScopes = map[string]int{signature: 1}
	s.returnContext = "\x00" + signature
	symbolic := s.traceRegister(signature, -1, "p0", 0)
	if len(symbolic) != 1 || symbolic[0].param != 0 || symbolic[0].labels != 0 {
		t.Fatalf("not a symbolic parameter: %+v", symbolic)
	}
	s.returnScopes[signature] = 0
	s.returnContext = ""
	concrete := s.traceRegister(signature, -1, "p0", 0)
	if len(concrete) != 1 || concrete[0].labels&LabelIntent == 0 || concrete[0].param != -1 {
		t.Fatalf("symbolic cache hid actual caller source: %+v", concrete)
	}
}

func TestRegisterMemoDoesNotSaveCycleCutAsComplete(t *testing.T) {
	p := NewProgram(DefaultConfig())
	addMethod(p, "Lapp/Loop;", "copy", "Ljava/lang/String;", "Ljava/lang/String;", true,
		`.locals 3`, `move-object v0, p0`, `:loop`, `move-object v1, v0`, `move-object v0, v1`, `if-nez v2, :loop`, `return-object v0`)
	s := registerMemoState(p)
	const signature = "Lapp/Loop;->copy(Ljava/lang/String;)Ljava/lang/String;"
	s.returnScopes = map[string]int{signature: 1}
	s.returnContext = "\x00" + signature
	_ = s.traceRegister(signature, 5, "v0", 0)
	if s.cycleCuts == 0 {
		t.Fatal("fixture did not traverse a loop cycle")
	}
	if _, cached := s.traceCache[registerTraceQuery{signature: signature, before: 5, register: "v0", returnContext: s.returnContext}]; cached {
		t.Fatal("cycle-cut result cached as a complete summary")
	}
}
