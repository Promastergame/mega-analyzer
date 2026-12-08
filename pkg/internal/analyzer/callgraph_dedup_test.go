package analyzer

import (
	"testing"

	"mega-analyzer/pkg/internal/types"
)

// The builder keeps one edge per caller/callee pair however often the call
// site repeats, and a method seen in two files keeps the first file.
func TestCallGraphBuilder_DeduplicatesEdgesWithoutSideMaps(t *testing.T) {
	exit := types.Invoke{Class: "Ljava/lang/System;", Method: "exit", Params: "I", ReturnType: "V"}
	nanoTime := types.Invoke{Class: "Ljava/lang/System;", Method: "nanoTime", Params: "", ReturnType: "J"}
	method := &types.SmaliMethod{Name: "run", Params: "()", ReturnType: "V",
		Invokes: []types.Invoke{exit, exit, nanoTime, exit}}
	builder := NewCallGraphBuilder()
	builder.AddMethod("Lcom/example/A;", method, "b.smali")
	builder.AddMethod("Lcom/example/A;", method, "a.smali")

	graph := builder.Build()
	if len(graph.Nodes) != 3 {
		t.Fatalf("got %d nodes, want the caller and two callees", len(graph.Nodes))
	}
	for _, node := range graph.Nodes {
		switch node.Method {
		case "run":
			if len(node.Calls) != 2 || node.File != "b.smali" {
				t.Fatalf("caller: %d calls in %q, want 2 calls in \"b.smali\"", len(node.Calls), node.File)
			}
		case "exit":
			if len(node.CalledBy) != 1 {
				t.Fatalf("callee: listed by %d callers, want 1", len(node.CalledBy))
			}
		}
	}
}

// A recursive call is one edge in both directions of the same node.
func TestCallGraphBuilder_SelfCall(t *testing.T) {
	recur := types.Invoke{Class: "Lcom/example/A;", Method: "run", Params: "()", ReturnType: "V"}
	builder := NewCallGraphBuilder()
	builder.AddMethod("Lcom/example/A;", &types.SmaliMethod{Name: "run", Params: "()", ReturnType: "V", Invokes: []types.Invoke{recur, recur}}, "a.smali")

	graph := builder.Build()
	if len(graph.Nodes) != 1 {
		t.Fatalf("got %d nodes, want 1", len(graph.Nodes))
	}
	for _, node := range graph.Nodes {
		if len(node.Calls) != 1 || len(node.CalledBy) != 1 {
			t.Fatalf("self call: %d calls, %d callers, want 1 and 1", len(node.Calls), len(node.CalledBy))
		}
	}
}
