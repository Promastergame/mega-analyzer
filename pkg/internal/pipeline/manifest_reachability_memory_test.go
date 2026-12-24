package pipeline

import (
	"fmt"
	"slices"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func methodPathChain(length int) (string, map[string]manifestReachabilityNode, map[string]string) {
	nodes := make(map[string]manifestReachabilityNode, length)
	parent := make(map[string]string, length)
	previous := ""
	for i := 0; i < length; i++ {
		key := fmt.Sprintf("node-%d", i)
		nodes[key] = manifestReachabilityNode{
			file: fmt.Sprintf("smali/example/Class%d.smali", i),
			m:    &types.SmaliMethod{Name: fmt.Sprintf("method%d", i), Params: "Ljava/lang/String;I", ReturnType: "Z"},
		}
		parent[key] = previous
		previous = key
	}
	return previous, nodes, parent
}

// Keep the previous reconstruction as an independent output oracle and
// benchmark baseline, including its exact long-path truncation behavior.
func legacyManifestMethodPath(key string, nodes map[string]manifestReachabilityNode, parent map[string]string) []string {
	path := []string{}
	for cur := key; cur != ""; cur = parent[cur] {
		node := nodes[cur]
		path = append(path, node.file+"::"+node.m.Name+"("+node.m.Params+")"+node.m.ReturnType)
	}
	slices.Reverse(path)
	if len(path) > 32 {
		path = append([]string{path[0], "…"}, path[len(path)-30:]...)
	}
	return path
}

func TestManifestMethodPathMatchesLegacyAtTruncationBoundary(t *testing.T) {
	_, nodes, parent := methodPathChain(4096)
	for _, depth := range []int{0, 1, 2, 29, 30, 31, 32, 33, 34, 64, 1000, 4096} {
		t.Run(fmt.Sprint(depth), func(t *testing.T) {
			key := ""
			if depth > 0 {
				key = fmt.Sprintf("node-%d", depth-1)
			}
			want := legacyManifestMethodPath(key, nodes, parent)
			got := manifestMethodPath(key, nodes, parent)
			if !slices.Equal(got, want) {
				t.Fatalf("depth %d: got %q, want %q", depth, got, want)
			}
			if len(got) > 32 {
				t.Fatalf("path retained %d frames", len(got))
			}
		})
	}
}

func TestManifestMethodPathKeepsFiniteWitnessForCyclicCalls(t *testing.T) {
	r := types.NewAnalysisResult("")
	r.AppPackage = "example"
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{
		ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example"><application android:name=".App"/></manifest>`,
	}}
	const file = "smali/example/App.smali"
	r.Files[file] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: "Lexample/App;", Methods: []types.SmaliMethod{
		{Name: "onCreate", ReturnType: "V", Invokes: []types.Invoke{{Class: "Lexample/App;", Method: "work", ReturnType: "V"}}},
		{Name: "work", ReturnType: "V", Invokes: []types.Invoke{{Class: "Lexample/App;", Method: "onCreate", ReturnType: "V"}}},
	}}}
	r.Findings = []finding.Finding{{Locations: []finding.Location{{File: file, Method: "work"}}}}
	graph := buildManifestReachabilityBounded(r, 10)
	work := &r.Files[file].SmaliClass.Methods[1]
	got := graph.MethodPaths[reachKey(file, work)]
	want := []string{file + "::onCreate()V", file + "::work()V"}
	if !slices.Equal(got, want) || graph.Reachable != 2 {
		t.Fatalf("cyclic calls changed witness: got %q, reachable %d", got, graph.Reachable)
	}
}

var manifestMethodPathBenchmarkResult []string

func BenchmarkManifestMethodPath(b *testing.B) {
	for _, depth := range []int{16, 4096} {
		key, nodes, parent := methodPathChain(depth)
		b.Run(fmt.Sprint(depth), func(b *testing.B) {
			for _, implementation := range []struct {
				name string
				path func(string, map[string]manifestReachabilityNode, map[string]string) []string
			}{
				{"legacy", legacyManifestMethodPath},
				{"bounded", manifestMethodPath},
			} {
				b.Run(implementation.name, func(b *testing.B) {
					b.ReportAllocs()
					for i := 0; i < b.N; i++ {
						manifestMethodPathBenchmarkResult = implementation.path(key, nodes, parent)
					}
				})
			}
		})
	}
}
