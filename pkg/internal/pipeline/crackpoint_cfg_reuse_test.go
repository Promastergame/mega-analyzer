package pipeline

import (
	"fmt"
	"reflect"
	"testing"

	"mega-analyzer/pkg/internal/cfg"
	"mega-analyzer/pkg/internal/contentcache"
	"mega-analyzer/pkg/internal/crackpoint"
	deobfuscator "mega-analyzer/pkg/internal/deobfuscation"
	"mega-analyzer/pkg/internal/types"
)

func crackPointCFGReuseFixture(methods int) *types.FileAnalysis {
	class := &types.SmaliClass{Name: "Lexample/License;"}
	file := &types.FileAnalysis{Path: "smali/example/License.smali", SmaliClass: class}
	builder := cfg.NewCFGBuilder()
	for i := 0; i < methods; i++ {
		method := types.SmaliMethod{
			Name: fmt.Sprintf("checkLicense%d", i), ReturnType: "Z", LineStart: 10 + i*20,
			Body: []string{
				".registers 1",
				"invoke-static {}, Lexample/Policy;->isLicensed()Z",
				"move-result v0",
				"if-eqz v0, :denied",
				"const/4 v0, 0x1",
				"return v0",
				":denied",
				"const/4 v0, 0x0",
				"return v0",
			},
		}
		class.Methods = append(class.Methods, method)
		file.MethodCFGs = append(file.MethodCFGs, buildMethodCFG(builder, class.Name, &class.Methods[i]))
	}
	return file
}

func TestAnalyzeCrackPointsRetainedGraphsAreReadOnly(t *testing.T) {
	file := crackPointCFGReuseFixture(3)
	untouched := crackPointCFGReuseFixture(3)
	if !reflect.DeepEqual(file.MethodCFGs, untouched.MethodCFGs) {
		t.Fatal("fixture graphs differ before analysis")
	}
	for _, graph := range file.MethodCFGs {
		if graph == nil {
			t.Fatal("fixture graph is nil")
		}
		// Production retains these graphs before the deobfuscation analysis.
		// Its projected simplifications must leave the original CFG intact.
		deobfuscator.NewDefaultEngine().Analyze(graph)
	}
	if !reflect.DeepEqual(file.MethodCFGs, untouched.MethodCFGs) {
		t.Fatal("deobfuscation changed the retained graphs")
	}
	timings := &InternalTimings{}
	got := analyzeCrackPoints(crackpoint.NewFinder(), file, file.SmaliClass.Name, nil, timings)
	if len(got) == 0 {
		t.Fatal("fixture produced no crack points")
	}
	if timings.CFGBuild.snapshot().calls != 0 {
		t.Fatal("retained graphs were rebuilt")
	}
	if !reflect.DeepEqual(file.MethodCFGs, untouched.MethodCFGs) {
		t.Fatal("crack-point finder mutated shared graphs")
	}
	untouched.MethodCFGs = nil
	freshTimings := &InternalTimings{}
	want := analyzeCrackPoints(crackpoint.NewFinder(), untouched, untouched.SmaliClass.Name, nil, freshTimings)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("retained and rebuilt graph output differs:\ngot %#v\nwant %#v", got, want)
	}
	if calls := freshTimings.CFGBuild.snapshot().calls; calls != 3 {
		t.Fatalf("fresh graph builds = %d, want 3", calls)
	}
}

func TestAnalyzeCrackPointsBuildsMissingRetainedSlots(t *testing.T) {
	file := crackPointCFGReuseFixture(3)
	want := analyzeCrackPoints(crackpoint.NewFinder(), file, file.SmaliClass.Name, nil, nil)
	file.MethodCFGs = file.MethodCFGs[:2]
	file.MethodCFGs[1] = nil // Both a nil slot and a missing slot need fallback.
	timings := &InternalTimings{}
	got := analyzeCrackPoints(crackpoint.NewFinder(), file, file.SmaliClass.Name, nil, timings)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("missing graph slots changed output:\ngot %#v\nwant %#v", got, want)
	}
	if calls := timings.CFGBuild.snapshot().calls; calls != 2 {
		t.Fatalf("fallback graph builds = %d, want 2", calls)
	}
}

func TestAnalyzeCrackPointsPreservesSummaryCacheWithRetainedGraph(t *testing.T) {
	for _, state := range []string{"missing", "trivial", "nontrivial"} {
		t.Run(state, func(t *testing.T) {
			file := crackPointCFGReuseFixture(1)
			want := analyzeCrackPoints(crackpoint.NewFinder(), file, file.SmaliClass.Name, nil, nil)
			store, err := contentcache.NewStore(contentcache.StoreConfig{BaseDir: t.TempDir(), Version: 1, MaxMemoryPerNS: 10})
			if err != nil {
				t.Fatal(err)
			}
			cache := contentcache.NewPipelineCache(store)
			body := file.SmaliClass.Methods[0].Body
			if state != "missing" {
				complexity := 2
				if state == "trivial" {
					complexity = 1
				}
				cache.PutCFGSummary(body, &contentcache.CachedCFGSummary{CyclomaticCompl: complexity})
			}
			timings := &InternalTimings{}
			got := analyzeCrackPoints(crackpoint.NewFinder(), file, file.SmaliClass.Name, cache, timings)
			if state == "trivial" {
				if len(got) != 0 {
					t.Fatal("a cached trivial summary must still skip the method")
				}
			} else if !reflect.DeepEqual(got, want) {
				t.Fatalf("summary cache changed crack points:\ngot %#v\nwant %#v", got, want)
			}
			snap := timings.CFGBuild.snapshot()
			if snap.calls != 0 {
				t.Fatal("retained graph was rebuilt")
			}
			if state == "missing" {
				if snap.cacheHits != 0 || snap.cacheMiss != 1 {
					t.Fatalf("missing summary counters: %+v", snap)
				}
				if _, ok := cache.GetCFGSummary(body); !ok {
					t.Fatal("retained graph did not populate the summary cache")
				}
			} else if snap.cacheHits != 1 || snap.cacheMiss != 0 {
				t.Fatalf("existing summary counters: %+v", snap)
			}
		})
	}
}

var crackPointCFGReuseBenchmarkResult []types.CrackPoint

func BenchmarkAnalyzeCrackPointsRetainedCFG(b *testing.B) {
	for _, retained := range []bool{false, true} {
		name := "rebuild"
		if retained {
			name = "reuse"
		}
		b.Run(name, func(b *testing.B) {
			file := crackPointCFGReuseFixture(3)
			if !retained {
				file.MethodCFGs = nil
			}
			finder := crackpoint.NewFinder()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				crackPointCFGReuseBenchmarkResult = analyzeCrackPoints(finder, file, file.SmaliClass.Name, nil, nil)
			}
		})
	}
}
