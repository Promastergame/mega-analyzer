package dataflow

import (
	"context"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/types"
)

func TestBackwardWallBudgetReportsPartialWithoutCancellingParent(t *testing.T) {
	config := DefaultConfig()
	config.MaxSliceTime = 2 * time.Millisecond
	p := NewProgram(config)
	// Large straight-line method, so we're exercising a wall-clock budget
	// during indexing, not hitting any method-count or slice-step ceilings.
	body := make([]string, 300000)
	for i := range body {
		body[i] = "invoke-static {}, Lapp/Helper;->read()Ljava/lang/String;"
	}
	addMethod(p, "Lapp/Heavy;", "run", "", "V", true, body...)
	addMethod(p, "Lapp/Light;", "run", "Landroid/content/Intent;", "V", true,
		`invoke-virtual {p0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`,
		`move-result-object v0`,
		`invoke-virtual {v1, v0}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;`,
		`return-void`)
	parent := context.Background()
	stats := p.Analyze(parent).Stats
	if !stats.LimitReached || !stats.SliceLimitReached || !stats.SliceTimeLimitReached || stats.Cancelled || parent.Err() != nil {
		t.Fatalf("wall-clock budget must mark only slicing partial: %+v, parent=%v", stats, parent.Err())
	}
	if stats.SliceTimeLimitPhase != "indexing" || stats.SliceSteps != 0 || stats.SinksVisited != 0 || stats.MethodsTruncated != 0 {
		t.Fatalf("test unexpectedly reached an unrelated ceiling: %+v", stats)
	}
}

func TestBackwardBudgetKeepsSDKHelpersInAppSlices(t *testing.T) {
	config := DefaultConfig()
	config.MaxSliceTime = time.Second
	config.MaxFindings = 1
	p := NewProgram(config)
	add := func(path, class, name, returnType string, body ...string) {
		p.AddClass(path, &types.SmaliClass{Name: class, Methods: []types.SmaliMethod{{
			Name: name, Params: "Landroid/content/Intent;", ReturnType: returnType,
			Access: types.AccessStatic, Body: body,
		}}})
	}
	add("sdk.smali", "La/a/a;", "read", "Ljava/lang/String;",
		`const-string v0, "command"`,
		`invoke-virtual {p0, v0}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`,
		`move-result-object v0`,
		`return-object v0`)
	body := []string{
		`invoke-static {p0}, La/a/a;->read(Landroid/content/Intent;)Ljava/lang/String;`,
		`move-result-object v0`,
		`invoke-virtual {v1, v0}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;`,
		`return-void`,
	}
	add("sdk.smali", "La/a/a;", "exec", "V", body...)
	add("app.smali", "Lz/z/b;", "exec", "V", body...)
	p.SetDeferredPaths(map[string]bool{"sdk.smali": true})
	result := p.Analyze(context.Background())
	if len(result.Findings) != 1 || !strings.HasPrefix(result.Findings[0].Location.Method, "Lz/z/b;->") || !strings.Contains(result.Findings[0].Source, "getStringExtra") {
		t.Fatalf("SDK path should be deprioritized, not cut out of an app trace: %+v", result)
	}
	if result.Stats.SliceTimeLimitReached || result.Stats.Cancelled {
		t.Fatalf("a completed slice must not be marked timed out: %+v", result.Stats)
	}
}

func TestBackwardRetriesPrimarySinkBeforeDeferredSDKSink(t *testing.T) {
	config := DefaultConfig()
	config.MaxFindings = 1
	p := NewProgram(config)
	// A large set of definitions consumes the primary sink's fair first pass.
	// The last definition is the source reached only by its retry.
	field := "Lapp/Trace;->value:Ljava/lang/String;"
	body := make([]string, 0, 8500)
	for i := 0; i < 4100; i++ {
		body = append(body, `const-string v0, "fixed"`, "sput-object v0, "+field)
	}
	source := []string{
		`invoke-virtual {v2, v1}, Landroid/location/LocationManager;->getLastKnownLocation(Ljava/lang/String;)Landroid/location/Location;`,
		`move-result-object v0`,
		`invoke-static {v0}, Ljava/lang/String;->valueOf(Ljava/lang/Object;)Ljava/lang/String;`,
		`move-result-object v0`,
	}
	sink := `invoke-static {v1, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I`
	body = append(body, source...)
	body = append(body, "sput-object v0, "+field, "return-void")
	addMethod(p, "Lapp/Definitions;", "populate", "", "V", true, body...)
	addMethod(p, "Lapp/Trace;", "record", "", "V", true, "sget-object v0, "+field, sink, "return-void")
	p.AddClass("vendor.smali", &types.SmaliClass{Name: "vendor.Trace", Methods: []types.SmaliMethod{{
		Name: "record", ReturnType: "V", Access: types.AccessStatic, Body: append(source, sink, "return-void"),
	}}})
	p.SetDeferredPaths(map[string]bool{"vendor.smali": true})

	result := p.Analyze(context.Background())
	if len(result.Findings) != 1 || result.Findings[0].Location.Method != "Lapp/Trace;->record()V" || result.Stats.SinksVisited != 1 || result.Stats.SlicesTruncated != 0 || result.Stats.SliceSteps <= 4096 {
		t.Fatalf("deferred SDK sink should not consume the finding budget ahead of the primary retry: %+v", result)
	}
}

func TestBackwardBudgetDoesNotOverrideParentDeadline(t *testing.T) {
	config := DefaultConfig()
	config.MaxSliceTime = time.Second
	parent, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	stats := NewProgram(config).Analyze(parent).Stats
	if !stats.LimitReached || !stats.Cancelled || stats.SliceTimeLimitReached {
		t.Fatalf("an expired caller deadline is not a slicing timeout: %+v", stats)
	}
}
