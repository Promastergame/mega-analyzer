package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const boundListenerInterfaceFixture = `.class public interface abstract Lapp/Listener;
.super Ljava/lang/Object;
.method public abstract delivered(Ljava/lang/String;)V
.end method`

const boundListenerWorkerFixture = `.class public Lapp/Worker;
.super Landroid/os/AsyncTask;
.field private listener:Lapp/Listener;
.method public constructor <init>(Lapp/Listener;)V
    .registers 2
    invoke-direct {v0}, Landroid/os/AsyncTask;-><init>()V
    iput-object v1, v0, Lapp/Worker;->listener:Lapp/Listener;
    return-void
.end method
.method protected onPostExecute(Ljava/lang/Object;)V
    .registers 3
    iget-object v0, v1, Lapp/Worker;->listener:Lapp/Listener;
    if-eqz v0, :done
    iget-object v0, v1, Lapp/Worker;->listener:Lapp/Listener;
    invoke-interface {v0, v2}, Lapp/Listener;->delivered(Ljava/lang/String;)V
    :done
    return-void
.end method`

func boundListenerFixture(t *testing.T, entry, extra string) *types.AnalysisResult {
	t.Helper()
	r := types.NewAnalysisResult("")
	r.Files["AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application android:name=".App"/></manifest>`}}
	sources := map[string]string{
		"Listener.smali": boundListenerInterfaceFixture,
		"Worker.smali":   boundListenerWorkerFixture,
		"App.smali": `.class public Lapp/App;
.super Landroid/app/Application;
.method public onCreate()V
    .locals 4
    ` + entry + `
    return-void
.end method
.method public static register(Lapp/Listener;)V
    .registers 3
    new-instance v0, Lapp/Worker;
    invoke-direct {v0, v2}, Lapp/Worker;-><init>(Lapp/Listener;)V
    const/4 v1, 0x0
    invoke-virtual {v0, v1}, Lapp/Worker;->execute([Ljava/lang/Object;)Landroid/os/AsyncTask;
    return-void
.end method
` + extra,
	}
	for _, name := range []string{"Actual", "Unregistered"} {
		sources[name+".smali"] = `.class public Lapp/` + name + `;
.super Ljava/lang/Object;
.implements Lapp/Listener;
.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method
.method public delivered(Ljava/lang/String;)V
    .locals 0
    return-void
.end method`
	}
	for path, source := range sources {
		r.Files[path] = &types.FileAnalysis{SmaliClass: parseCryptoFixture(t, source)}
	}
	for _, name := range []string{"Actual", "Unregistered"} {
		r.Findings = append(r.Findings, finding.Finding{Locations: []finding.Location{{File: name + ".smali", Method: "delivered"}}})
	}
	return r
}

func TestBoundListenerReachabilityFollowsRegisteredObjectThroughConstructor(t *testing.T) {
	r := boundListenerFixture(t, `new-instance v0, Lapp/Actual;
    invoke-direct {v0}, Lapp/Actual;-><init>()V
    new-instance v1, Lapp/Unregistered;
    invoke-direct {v1}, Lapp/Unregistered;-><init>()V
    invoke-static {v0}, Lapp/App;->register(Lapp/Listener;)V`, "")
	r.StaticReachability = buildManifestReachability(r)
	annotateReachability(r)
	if got := r.Findings[0].Reachability; got == nil || got.Status != "reachable_static" || !strings.Contains(strings.Join(got.Path, " "), "Worker.smali::onPostExecute") {
		t.Fatalf("registered concrete callback path missing: %+v", got)
	}
	if r.Findings[1].Reachability.Status != "no_static_path_found" {
		t.Fatal("unregistered interface implementation was expanded by CHA")
	}
}

func TestBoundListenerReachabilityRejectsUnreachableRegistration(t *testing.T) {
	r := boundListenerFixture(t, "", `.method private unused()V
    .locals 1
    new-instance v0, Lapp/Actual;
    invoke-direct {v0}, Lapp/Actual;-><init>()V
    invoke-static {v0}, Lapp/App;->register(Lapp/Listener;)V
    return-void
.end method`)
	r.StaticReachability = buildManifestReachability(r)
	annotateReachability(r)
	for _, item := range r.Findings {
		if item.Reachability.Status != "no_static_path_found" {
			t.Fatalf("unreachable constructor/registration created an edge: %+v", item)
		}
	}
}

func TestBoundListenerReachabilityKeepsWorkerInstancesSeparate(t *testing.T) {
	r := boundListenerFixture(t, `new-instance v0, Lapp/Actual;
    invoke-direct {v0}, Lapp/Actual;-><init>()V
    new-instance v1, Lapp/Worker;
    invoke-direct {v1, v0}, Lapp/Worker;-><init>(Lapp/Listener;)V
    new-instance v0, Lapp/Unregistered;
    invoke-direct {v0}, Lapp/Unregistered;-><init>()V
    new-instance v2, Lapp/Worker;
    invoke-direct {v2, v0}, Lapp/Worker;-><init>(Lapp/Listener;)V
    const/4 v3, 0x0
    invoke-virtual {v2, v3}, Lapp/Worker;->execute([Ljava/lang/Object;)Landroid/os/AsyncTask;`, "")
	r.StaticReachability = buildManifestReachability(r)
	annotateReachability(r)
	if r.Findings[0].Reachability.Status != "no_static_path_found" || r.Findings[1].Reachability.Status != "reachable_static" {
		t.Fatalf("listener of an unexecuted worker leaked to another instance: %+v", r.Findings)
	}
}

func TestBoundListenerReachabilityRejectsMutableSharedField(t *testing.T) {
	r := boundListenerFixture(t, `new-instance v0, Lapp/Actual;
    invoke-direct {v0}, Lapp/Actual;-><init>()V
    invoke-static {v0}, Lapp/App;->register(Lapp/Listener;)V`, "")
	r.Files["Worker.smali"].SmaliClass = parseCryptoFixture(t, boundListenerWorkerFixture+`
.method public setListener(Lapp/Listener;)V
    .locals 0
    iput-object p1, p0, Lapp/Worker;->listener:Lapp/Listener;
    return-void
.end method`)
	r.StaticReachability = buildManifestReachability(r)
	annotateReachability(r)
	if r.Findings[0].Reachability.Status != "no_static_path_found" {
		t.Fatal("mutable listener field was treated as a stable constructor binding")
	}
}

func TestBoundListenerReachabilityDoesNotCrossEmbeddedAPK(t *testing.T) {
	r := boundListenerFixture(t, `new-instance v0, Lapp/Actual;
    invoke-direct {v0}, Lapp/Actual;-><init>()V
    invoke-static {v0}, Lapp/App;->register(Lapp/Listener;)V`, "")
	for _, path := range []string{"Listener.smali", "Worker.smali", "Actual.smali"} {
		r.Files["payload.apk!/classes.dex!/"+path] = &types.FileAnalysis{SmaliClass: r.Files[path].SmaliClass}
	}
	r.Findings = append(r.Findings, finding.Finding{Locations: []finding.Location{{File: "payload.apk!/classes.dex!/Actual.smali", Method: "delivered"}}})
	r.StaticReachability = buildManifestReachability(r)
	annotateReachability(r)
	if r.Findings[0].Reachability.Status != "reachable_static" || r.Findings[2].Reachability.Status != "no_static_path_found" {
		t.Fatalf("concrete listener binding crossed the embedded scope: %+v", r.Findings)
	}
}

func TestBoundListenerParameterRegisterAliases(t *testing.T) {
	m := &types.SmaliMethod{Params: "J[DLapp/Listener;", Registers: 7}
	if got := boundListenerRegister(m, "p4"); got != "v6" {
		t.Fatalf("wide/array parameters alias wrong register: %s", got)
	}
}

func TestBoundListenerResolverExplicitBindings(t *testing.T) {
	r := boundListenerFixture(t, `new-instance v0, Lapp/Actual;
    invoke-direct {v0}, Lapp/Actual;-><init>()V
    invoke-static {v0}, Lapp/App;->register(Lapp/Listener;)V`, "")
	nodes := map[string]manifestReachabilityNode{}
	byClass, bySig := map[string][]string{}, map[string][]string{}
	supers, reachable := map[string]string{}, map[string]string{}
	for path, f := range r.Files {
		if f.SmaliClass == nil {
			continue
		}
		c := f.SmaliClass
		ck := boundListenerClassKey("outer", c.Name)
		supers[ck] = c.SuperClass
		for i := range c.Methods {
			m := &c.Methods[i]
			key := reachKey(path, m)
			nodes[key] = manifestReachabilityNode{path, "outer", m, false}
			byClass[ck] = append(byClass[ck], key)
			bySig[ck+"->"+m.Name+"("+m.Params+")"+m.ReturnType] = append(bySig[ck+"->"+m.Name+"("+m.Params+")"+m.ReturnType], key)
			if m.Name != "delivered" {
				reachable[key] = ""
			}
		}
	}
	resolver := newBoundListenerResolver(nodes, r.Files, byClass, bySig, supers)
	edges, _ := resolver.expand(reachable)
	if len(edges) != 1 || !strings.HasPrefix(edges[0].to, "Actual.smali") {
		t.Fatalf("concrete binding not resolved; edges=%+v implements=%v actual=%+v iface=%+v", edges, resolver.implements("outer", "app/Actual", "Lapp/Listener;"), *resolver.classes["outer\x00app/Actual"], *resolver.classes["outer\x00app/Listener"])
	}
}
