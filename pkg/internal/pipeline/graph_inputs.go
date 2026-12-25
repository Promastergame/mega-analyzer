package pipeline

import (
	"runtime"
	"runtime/debug"
	"sort"
	"sync"
	"sync/atomic"

	"mega-analyzer/pkg/internal/dataflow"
	"mega-analyzer/pkg/internal/dexir"
	dexiradapters "mega-analyzer/pkg/internal/dexir/adapters"
	"mega-analyzer/pkg/internal/types"
	"mega-analyzer/pkg/logger"
)

// The call graphs and the data-flow program used to be filled while the scan
// was running: every app-code class was converted to dexir for the typed call
// graph and added to the legacy builder, and every non-library method body
// was copied and normalized into the data-flow program. Those indexes were
// then held until the call_graph and data_flow stages, on top of the parsed
// classes they are derived from — about 600 MB on a packed sample, right
// where the heap peak sits. The scan now records references to classes it
// retains anyway (every parsed class stays in androidCodeIndex), and each
// index is built at the stage that consumes it.

// callGraphInput is one app-code class awaited by both call-graph builders.
type callGraphInput struct {
	path  string
	class *types.SmaliClass
	lines []string
}

// dataFlowInput is one non-library class awaited by the data-flow program.
type dataFlowInput struct {
	path  string
	class *types.SmaliClass
}

type graphInputs struct {
	mu        sync.Mutex
	callGraph []callGraphInput
	dataFlow  []dataFlowInput
}

func (g *graphInputs) addCallGraph(path string, class *types.SmaliClass, lines []string) {
	g.mu.Lock()
	g.callGraph = append(g.callGraph, callGraphInput{path: path, class: class, lines: lines})
	g.mu.Unlock()
}

func (g *graphInputs) addDataFlow(path string, class *types.SmaliClass) {
	g.mu.Lock()
	g.dataFlow = append(g.dataFlow, dataFlowInput{path: path, class: class})
	g.mu.Unlock()
}

func (g *graphInputs) clear() {
	g.mu.Lock()
	g.callGraph, g.dataFlow = nil, nil
	g.mu.Unlock()
}

// forEachIndex runs fn over [0, n) on at most workers goroutines. Results are
// written by index, so the outcome does not depend on scheduling.
func forEachIndex(n, workers int, fn func(i int)) {
	if workers > n {
		workers = n
	}
	if workers < 2 {
		for i := 0; i < n; i++ {
			fn(i)
		}
		return
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				fn(i)
			}
		}()
	}
	wg.Wait()
}

func (p *Pipeline) stageWorkers(n int) int {
	return min(p.effectiveWorkerCount(), runtime.GOMAXPROCS(0), n)
}

// callGraphInputs takes the recorded call-graph classes out of the scan
// state, in path order, so a method declared in two scanned copies is
// attributed to the same file on every run.
func (p *Pipeline) callGraphInputs() []callGraphInput {
	p.graphInputs.mu.Lock()
	inputs := p.graphInputs.callGraph
	p.graphInputs.callGraph = nil
	p.graphInputs.mu.Unlock()
	sort.Slice(inputs, func(i, j int) bool {
		if inputs[i].path != inputs[j].path {
			return inputs[i].path < inputs[j].path
		}
		return inputs[i].class.Name < inputs[j].class.Name
	})
	return inputs
}

// releaseLineOffsets drops the line indexes the detectors used during the
// scan (~35 MB on a packed sample). Only the scan and the recovered-class
// commit step read FileAnalysis.LineOffsets.
func (p *Pipeline) releaseLineOffsets() {
	if p.result == nil {
		return
	}
	for _, files := range []map[string]*types.FileAnalysis{p.result.Files, p.androidCodeIndex} {
		for _, file := range files {
			if file != nil {
				file.LineOffsets = nil
			}
		}
	}
}

// buildTypedCallGraph converts the recorded classes to dexir and hands them
// to the typed builder. The conversion is the larger of the two graph inputs
// (~270 MB on a packed sample) and is released as soon as the graph is built.
func (p *Pipeline) buildTypedCallGraph(inputs []callGraphInput) {
	if len(inputs) == 0 {
		return
	}
	converted := make([]*dexir.Class, len(inputs))
	forEachIndex(len(inputs), p.stageWorkers(len(inputs)), func(i int) {
		defer func() {
			// Same containment as a scan worker: one rejected class must not
			// take the post-processing down with it.
			if r := recover(); r != nil {
				logger.Error("Call graph class conversion panic recovered",
					"file", inputs[i].path, "class", inputs[i].class.Name,
					"panic", r, "stack", string(debug.Stack()),
				)
				p.stats.ErrorCount.Add(1)
			}
		}()
		converted[i] = dexiradapters.FromSmaliClassLines(inputs[i].class, inputs[i].lines)
	})
	for i := range inputs {
		p.typedCGBuilder.AddClass(converted[i])
	}
}

// buildLegacyCallGraph adds the recorded methods to the legacy builder.
func (p *Pipeline) buildLegacyCallGraph(inputs []callGraphInput) {
	for _, input := range inputs {
		for m := range input.class.Methods {
			p.cgBuilder.AddMethod(input.class.Name, &input.class.Methods[m], input.path)
		}
	}
}

// loadDataFlow ingests the recorded classes into the data-flow program.
func (p *Pipeline) loadDataFlow() {
	p.graphInputs.mu.Lock()
	inputs := p.graphInputs.dataFlow
	p.graphInputs.dataFlow = nil
	p.graphInputs.mu.Unlock()
	// The scan records app/unknown classes directly. Known SDK classes,
	// including those retained only in the Android index, still participate
	// as callees, callers and field writers in higher-priority slices.
	registered := make(map[string]bool, len(inputs))
	for _, input := range inputs {
		registered[input.path] = true
	}
	for path, file := range p.androidCodeIndex {
		if file != nil && file.IsLibrary && file.SmaliClass != nil && !registered[path] {
			inputs = append(inputs, dataFlowInput{path: path, class: file.SmaliClass})
		}
	}
	if len(inputs) == 0 {
		return
	}
	sort.Slice(inputs, func(i, j int) bool {
		if inputs[i].path != inputs[j].path {
			return inputs[i].path < inputs[j].path
		}
		return inputs[i].class.Name < inputs[j].class.Name
	})

	prepared := make([]dataflow.PreparedClass, len(inputs))
	forEachIndex(len(inputs), p.stageWorkers(len(inputs)), func(i int) {
		prepared[i] = dataflow.PrepareClass(inputs[i].path, inputs[i].class)
	})
	for _, class := range prepared {
		p.dataFlow.AddPreparedClass(class)
	}
}
