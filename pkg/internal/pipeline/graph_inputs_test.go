package pipeline

import (
	"context"
	"testing"

	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/types"
)

const graphInputClass = `.class public Lcom/example/Loader;
.super Ljava/lang/Object;

.method public static run()V
    .locals 1
    const/4 v0, 0x0
    invoke-static {v0}, Ljava/lang/System;->exit(I)V
    return-void
.end method
`

// buildTestCallGraphs mirrors the order of the call_graph stage.
func buildTestCallGraphs(p *Pipeline) {
	inputs := p.callGraphInputs()
	p.buildTypedCallGraph(inputs)
	p.buildLegacyCallGraph(inputs)
}

// newGraphInputPipeline returns a pipeline at the state the scan starts from.
func newGraphInputPipeline(t *testing.T) *Pipeline {
	t.Helper()
	p := newDeobfTestPipeline(t)
	p.resetRunState("app")
	return p
}

// scanGraphInput runs one app-code class through the scan step that used to
// fill the call-graph builders and the data-flow program.
func scanGraphInput(t *testing.T, p *Pipeline, path string) {
	t.Helper()
	reader := parser.NewSmaliParser(graphInputClass)
	class, err := reader.Parse()
	if err != nil {
		t.Fatalf("Parse %s: %v", path, err)
	}
	analysis := types.NewFileAnalysis(path, types.FileTypeDex, 0)
	analysis.IsAppCode = true
	p.processSmaliClass(analysis, class, reader.Lines())
}

// The scan only records the classes; the graphs and the program are filled at
// the stages that consume them, in path order rather than scan order.
func TestGraphInputsAreBuiltAtConsumingStages(t *testing.T) {
	p := newGraphInputPipeline(t)

	scanGraphInput(t, p, "classes.dex#code/com/example/Loader.smali")
	if len(p.graphInputs.callGraph) != 1 || len(p.graphInputs.dataFlow) != 1 {
		t.Fatalf("recorded %d call-graph and %d data-flow inputs, want 1 and 1", len(p.graphInputs.callGraph), len(p.graphInputs.dataFlow))
	}
	if p.cgBuilder.NodeCount() != 0 {
		t.Fatalf("the scan filled the call graph with %d nodes", p.cgBuilder.NodeCount())
	}
	if discovered := p.dataFlow.Analyze(context.Background()).Stats.MethodsDiscovered; discovered != 0 {
		t.Fatalf("the scan filled the data-flow program with %d methods", discovered)
	}

	buildTestCallGraphs(p)
	if len(p.graphInputs.callGraph) != 0 {
		t.Fatal("call-graph inputs were kept after the build")
	}
	graph := p.cgBuilder.Build()
	var loader *types.MethodNode
	for _, node := range graph.Nodes {
		if node.Method == "run" {
			loader = node
		}
	}
	if loader == nil || len(loader.Calls) != 1 || loader.File != "classes.dex#code/com/example/Loader.smali" {
		t.Fatalf("legacy call graph after the build: %+v", loader)
	}
	// The loader method and its one callee.
	if typed := p.typedCGBuilder.Build().Stats(); typed.Nodes != 2 || typed.Edges != 1 {
		t.Fatalf("typed call graph after the build: %+v", typed)
	}

	p.loadDataFlow()
	if len(p.graphInputs.dataFlow) != 0 {
		t.Fatal("data-flow inputs were kept after the load")
	}
	if discovered := p.dataFlow.Analyze(context.Background()).Stats.MethodsDiscovered; discovered != 1 {
		t.Fatalf("data-flow program after the load holds %d methods, want 1", discovered)
	}
}

// The same class recovered in two containers is attributed to one file on
// every run, whichever path the scan recorded first.
func TestCallGraphInputsCommitInPathOrder(t *testing.T) {
	fileFor := func(paths ...string) string {
		p := newGraphInputPipeline(t)
		for _, path := range paths {
			scanGraphInput(t, p, path)
		}
		buildTestCallGraphs(p)
		for _, node := range p.cgBuilder.Build().Nodes {
			if node.Method == "run" {
				return node.File
			}
		}
		return ""
	}
	first := fileFor("recovered_code/b.dex#code/com/example/Loader.smali", "recovered_code/a.dex#code/com/example/Loader.smali")
	second := fileFor("recovered_code/a.dex#code/com/example/Loader.smali", "recovered_code/b.dex#code/com/example/Loader.smali")
	if first == "" || first != second {
		t.Fatalf("the shared method is attributed to %q and %q, want the same path-bound file", first, second)
	}
}

// The line indexes are detector state: once the scan is over they are dropped
// from retained and indexed files alike.
func TestReleaseLineOffsets(t *testing.T) {
	p := newGraphInputPipeline(t)
	retained := &types.FileAnalysis{Path: "classes.dex#code/a.smali", LineOffsets: types.NewLineOffsets([]byte("a\nb\n"))}
	indexed := &types.FileAnalysis{Path: "classes.dex#code/b.smali", LineOffsets: types.NewLineOffsets([]byte("a\nb\n"))}
	p.result.Files[retained.Path] = retained
	p.androidCodeIndex[indexed.Path] = indexed

	p.releaseLineOffsets()

	if retained.LineOffsets != nil || indexed.LineOffsets != nil {
		t.Fatalf("line indexes survived the release: retained=%v indexed=%v", retained.LineOffsets != nil, indexed.LineOffsets != nil)
	}
	if retained.Path != "classes.dex#code/a.smali" || p.result.Files[retained.Path] != retained {
		t.Fatal("the release must only clear the line index")
	}
}
