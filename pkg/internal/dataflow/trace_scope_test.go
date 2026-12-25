package dataflow

import (
	"context"
	"strings"
	"testing"
)

func TestForeignSymbolicParameterKeepsItsOwner(t *testing.T) {
	p := NewProgram(DefaultConfig())
	addMethod(p, "Lapp/A;", "copy", "Ljava/lang/String;", "Ljava/lang/String;", true, `return-object p0`)
	addMethod(p, "Lapp/B;", "copy", "Ljava/lang/String;", "Ljava/lang/String;", true, `return-object p0`)
	addMethod(p, "Lapp/Caller;", "run", "Landroid/content/Intent;", "V", true,
		`invoke-virtual {p0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`, `move-result-object v0`,
		`invoke-static {v0}, Lapp/B;->copy(Ljava/lang/String;)Ljava/lang/String;`, `return-void`)
	s := registerMemoState(p)
	call, _ := parseInvoke(`invoke-static {v0}, Lapp/B;->copy(Ljava/lang/String;)Ljava/lang/String;`)
	const owner = "Lapp/A;->copy(Ljava/lang/String;)Ljava/lang/String;"
	got := s.bindCalleeParams("Lapp/Caller;->run(Landroid/content/Intent;)V", 1, call, []sliceHit{{param: 0, paramOwner: owner}}, 0)
	if len(got) != 1 || got[0].paramOwner != owner || got[0].labels != 0 {
		t.Fatalf("foreign parameter rebound at B call: %+v", got)
	}
	if len(uniqueSliceHits([]sliceHit{{param: 0, paramOwner: owner}, {param: 0, paramOwner: call.signature}})) != 2 {
		t.Fatal("dedup erased parameter owner")
	}
}

func TestArrayReturnScopeDoesNotPoisonConcreteRegisterMemo(t *testing.T) {
	p := NewProgram(DefaultConfig())
	addMethod(p, "Lapp/Identity;", "array", "Ljava/lang/String;", "[Ljava/lang/String;", true,
		`filled-new-array {p0}, [Ljava/lang/String;`, `move-result-object v0`, `return-object v0`)
	addMethod(p, "Lapp/Caller;", "run", "Landroid/content/Intent;", "V", true,
		`invoke-virtual {p0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`, `move-result-object v0`,
		`invoke-static {v0}, Lapp/Identity;->array(Ljava/lang/String;)[Ljava/lang/String;`, `return-void`)
	s := registerMemoState(p)
	const signature = "Lapp/Identity;->array(Ljava/lang/String;)[Ljava/lang/String;"
	_ = s.traceArrayReturns(s.methods[signature], arrayQuery{element: true, index: 0, known: true}, 0)
	if s.returnContext != "" {
		t.Fatal("array scope not restored")
	}
	got := s.traceRegister(signature, -1, "p0", 0)
	if len(got) != 1 || got[0].labels&LabelIntent == 0 || got[0].param >= 0 {
		t.Fatalf("symbolic array scope hid caller origin: %+v", got)
	}
}

func TestWebCallbackAndUnknownManifestScopeKeepTheirEntrySources(t *testing.T) {
	p := NewProgram(DefaultConfig())
	p.SetExportedComponents(map[string]struct{}{})
	p.SetManifestComponents(map[string]struct{}{"outer.PrivateActivity": {}})
	addMethod(p, "Lapp/WebClient;", "shouldOverrideUrlLoading", "Landroid/webkit/WebView;Ljava/lang/String;", "Z", false,
		`invoke-virtual {p1, p2}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V`, `const/4 v0, 0x1`, `return v0`)
	addMethod(p, "Lnested/Receiver;", "onReceive", "Landroid/content/Context;Landroid/content/Intent;", "V", false,
		`invoke-virtual {p1, p2}, Landroid/content/Context;->startActivity(Landroid/content/Intent;)V`, `return-void`)
	r := p.Analyze(context.Background())
	if !hasCategory(r, "webview_injection") || !hasCategory(r, "intent_redirection") {
		t.Fatalf("outer manifest erased non-component or recovered-scope source: %+v", r.Findings)
	}
}

func TestArrayCycleCutDoesNotCacheScalarAbsence(t *testing.T) {
	p := NewProgram(DefaultConfig())
	addMethod(p, "Lapp/Read;", "first", "[Ljava/lang/String;", "Ljava/lang/String;", true,
		`const/4 v1, 0x0`, `aget-object v0, p0, v1`, `return-object v0`)
	addMethod(p, "Lapp/Caller;", "run", "Landroid/content/Intent;", "V", true,
		`invoke-virtual {p0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`, `move-result-object v0`,
		`filled-new-array {v0}, [Ljava/lang/String;`, `move-result-object v2`,
		`invoke-static {v2}, Lapp/Read;->first([Ljava/lang/String;)Ljava/lang/String;`, `return-void`)
	s := registerMemoState(p)
	const signature = "Lapp/Read;->first([Ljava/lang/String;)Ljava/lang/String;"
	key := strings.Join([]string{"array", signature, "0", "p0", (arrayQuery{element: true, index: 0, known: true}).key()}, "\x00")
	s.visited[key] = struct{}{}
	_ = s.traceRegister(signature, 1, "v0", 0)
	if _, cached := s.traceCache[registerTraceQuery{signature: signature, before: 1, register: "v0"}]; cached {
		t.Fatal("array cycle cut cached as complete scalar absence")
	}
	delete(s.visited, key)
	got := s.traceRegister(signature, 1, "v0", 0)
	if len(got) == 0 || got[0].labels&LabelIntent == 0 {
		t.Fatalf("array cycle cache hid actual caller source: %+v", got)
	}
}

func TestPrivateActivityCanReceiveUntrustedExternalResult(t *testing.T) {
	p := NewProgram(DefaultConfig())
	p.SetExportedComponents(map[string]struct{}{})
	p.SetManifestComponents(map[string]struct{}{"app.PrivateActivity": {}})
	addMethod(p, "Lapp/PrivateActivity;", "onActivityResult", "IILandroid/content/Intent;", "V", false,
		`invoke-virtual {p0, p3}, Landroid/content/Context;->startActivity(Landroid/content/Intent;)V`, `return-void`)
	r := p.Analyze(context.Background())
	if !hasCategory(r, "intent_redirection") {
		t.Fatalf("exported=false erased result from an external activity: %+v", r.Findings)
	}
}
