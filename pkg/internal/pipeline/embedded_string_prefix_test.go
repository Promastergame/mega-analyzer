package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/parser"
)

func TestEmbeddedStringPrefixExternalDEX(t *testing.T) {
	dir, target := os.Getenv("MEGA_TEST_PREFIX_DEX_DIR"), os.Getenv("MEGA_TEST_PREFIX_CLASS")
	if dir == "" || target == "" {
		t.Skip("set a local inert DEX directory and target class")
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.dex"))
	if err != nil || len(paths) == 0 || len(paths) > 32 {
		t.Fatalf("invalid DEX fixtures: %v", err)
	}
	var bundles []*apkloader.OwnedDEXBundle
	var units []embeddedCodeClass
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		index, err := newEmbeddedDEXIndex(context.Background(), data, filepath.Base(path), true)
		if err != nil {
			t.Fatal(err)
		}
		bundles = append(bundles, index.bundle)
		units = append(units, index.classes...)
	}
	index := &embeddedCodeIndex{bundle: mergeEmbeddedStaticBundles(context.Background(), bundles), classes: units}
	found := make(map[string]bool)
	expected := strings.Split(os.Getenv("MEGA_TEST_PREFIX_URLS"), "|")
	for _, unit := range units {
		if "L"+serviceClassDescriptor(unit.class.Name)+";" != target && !strings.Contains(string(unit.ir), target+"->") {
			continue
		}
		view, folds := foldEmbeddedStringCalls(context.Background(), index, unit)
		_, prefixes := foldEmbeddedStringPrefixes(context.Background(), index, unit, view)
		for _, fold := range append(folds, prefixes...) {
			for _, value := range expected {
				if value != "" && fold.value == value {
					found[value] = true
					t.Logf("%s: %s; %s", unit.path, fold.value, fold.descriptor)
				}
			}
		}
	}
	for _, value := range expected {
		if value != "" && !found[value] {
			t.Errorf("expected independently supplied URL was not recovered: %s", value)
		}
	}
}

func embeddedPreferencePrefixFixture(t *testing.T, callerDefault, beforeDecoder, wrapperReturn string) (*embeddedCodeIndex, embeddedCodeClass) {
	t.Helper()
	sources := map[string]string{
		"Prefs": `.class public Lfixture/Prefs;
.super Ljava/lang/Object;
.method public static get(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
 .registers 3
 const-string p1, "host-key"
 invoke-static {p0}, Lfixture/Prefs;->prepare(Landroid/content/Context;)V
 sget-object p0, Lfixture/Prefs;->prefs:Landroid/content/SharedPreferences;
 invoke-interface {p0, p1, p2}, Landroid/content/SharedPreferences;->getString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
 move-result-object p0
 ` + wrapperReturn + `
 return-object p0
.end method
`,
		"Decode": `.class public Lfixture/Decode;
.super Ljava/lang/Object;
.method public static url(Ljava/lang/String;)Ljava/lang/String;
 .registers 3
 new-instance v0, Ljava/lang/StringBuilder;
 invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
 invoke-virtual {v0, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
 const-string v1, "https://controller.invalid/"
 invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
 const-string v1, "gate.php"
 invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
 invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
 move-result-object v0
 invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;
 return-object v0
.end method
`,
		"Caller": `.class public Lfixture/Caller;
.super Ljava/lang/Object;
.method public static run(Landroid/content/Context;)V
 .registers 5
 :before_default
 const-string v0, "host-key"
 ` + callerDefault + `
 invoke-static {p0, v0, v1}, Lfixture/Prefs;->get(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
 move-result-object v0
 invoke-virtual {v0}, Ljava/lang/String;->length()I
 move-result v1
 if-lez v1, :join
 const-string v0, "preference-override"
 :join
 ` + beforeDecoder + `
 invoke-static {v0}, Lfixture/Decode;->url(Ljava/lang/String;)Ljava/lang/String;
 move-result-object v0
 return-void
.end method
`,
	}
	var bundles []*apkloader.OwnedDEXBundle
	var caller embeddedCodeClass
	for _, name := range []string{"Prefs", "Decode", "Caller"} {
		data, _, err := apkloader.AssembleSmaliText(name+".smali", sources[name], 28)
		if err != nil {
			t.Fatal(err)
		}
		index, err := newEmbeddedDEXIndex(context.Background(), data, name+".dex", true)
		if err != nil {
			t.Fatal(err)
		}
		bundles = append(bundles, index.bundle)
		if name == "Caller" {
			caller = index.classes[0]
		}
	}
	return &embeddedCodeIndex{bundle: mergeEmbeddedStaticBundles(context.Background(), bundles)}, caller
}

func TestEmbeddedPreferenceDefaultPrefixUsesProvenDefaultAndCallerBranch(t *testing.T) {
	index, unit := embeddedPreferencePrefixFixture(t, `const-string v1, ""`, "", "")
	view, folds := foldEmbeddedStringCalls(context.Background(), index, unit)
	if len(folds) != 1 || folds[0].value != "https://controller.invalid/gate.php" || folds[0].source != "pure_static_prefix" || !strings.Contains(folds[0].descriptor, "SharedPreferences literal default candidate") || !strings.Contains(folds[0].descriptor, "runtime override and selected return unverified") {
		t.Fatalf("proven default prefix was lost or asserted a runtime selection: %+v", folds)
	}
	if string(view) != string(unit.ir) {
		t.Fatal("default candidate was substituted for a selected runtime return")
	}
	if folds[0].line <= 0 || !strings.Contains(strings.Split(string(unit.ir), "\n")[folds[0].line-1], "Lfixture/Decode;->url") {
		t.Fatal("default candidate lost the exact decoder call site")
	}
}

func TestEmbeddedPreferenceDefaultPrefixRejectsUnknownOrMutatedBinding(t *testing.T) {
	for _, tc := range []struct{ name, defaultInsn, effect, ret string }{
		{"unknown-default", `sget-object v1, Lfixture/Unknown;->value:Ljava/lang/String;`, "", ""},
		{"overwritten-getter-return", `const-string v1, ""`, "", `const-string p0, "different"`},
		{"effect-before-decoder", `const-string v1, ""`, `invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;`, ""},
		{"overwritten-candidate", `const-string v1, ""`, `sget-object v0, Lfixture/Unknown;->value:Ljava/lang/String;`, ""},
		{"branch-outside-slice", `const-string v1, ""`, `goto :before_default`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			index, unit := embeddedPreferencePrefixFixture(t, tc.defaultInsn, tc.effect, tc.ret)
			_, folds := foldEmbeddedStringCalls(context.Background(), index, unit)
			if len(folds) != 0 {
				t.Fatalf("unproven default binding produced candidates: %+v", folds)
			}
		})
	}
}

func embeddedPrefixFixture(t *testing.T) (*embeddedCodeIndex, embeddedCodeClass) {
	t.Helper()
	method := embeddedTestStringMethod("prefix", nil, 2, 0,
		[]uint16{0x001a, 0, 0x011a, 1, 0x206e, 0, 0x0010, 0x000c, 0x0071, 1, 0, 0x0011})
	method.References.Strings[0] = "https://controller.invalid"
	method.References.Strings[1] = "/api"
	method.References.Methods[0] = apkloader.Method{ClassName: "Ljava/lang/String;", MethodName: "concat", Parameters: []string{"Ljava/lang/String;"}, ReturnType: "Ljava/lang/String;"}
	method.References.Methods[1] = apkloader.Method{ClassName: "Ljava/lang/Runtime;", MethodName: "getRuntime", ReturnType: "Ljava/lang/Runtime;"}
	method.InvokeArgs = map[uint32][]uint16{4: {0, 1}}
	ir := []byte(`.class public Lunrelated/Decode;
.super Ljava/lang/Object;
.method public static prefix()Ljava/lang/String;
.registers 2
const-string v0, "https://controller.invalid"
const-string v1, "/api"
invoke-virtual {v0, v1}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
move-result-object v0
invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;
return-object v0
.end method
`)
	p := parser.NewSmaliParser(string(ir))
	class, err := p.Parse()
	if err != nil {
		t.Fatal(err)
	}
	for i := range class.Methods {
		m := &class.Methods[i]
		m.Body = p.Lines()[m.LineStart-1 : m.LineEnd]
	}
	return &embeddedCodeIndex{bundle: &apkloader.OwnedDEXBundle{Resolver: apkloader.NewOwnedMethodResolver([]apkloader.OwnedDEXMethod{method})}},
		embeddedCodeClass{class: class, ir: ir, lines: p.Lines()}
}

func TestEmbeddedStaticPrefixKeepsCandidateBeforeUnknownEffect(t *testing.T) {
	index, unit := embeddedPrefixFixture(t)
	method, _ := index.bundle.Resolver.Resolve("Lunrelated/Decode;->prefix()Ljava/lang/String;")
	values, steps := embeddedStaticPrefixValues(context.Background(), index, method, nil)
	if len(values) != 1 || values[0].Value != "https://controller.invalid/api" || values[0].Offset != 4 || steps <= 0 {
		t.Fatalf("candidate before unknown call lost: values=%+v, steps=%d", values, steps)
	}
	if _, result, ok := apkloader.EvaluateOwnedStaticMethod(context.Background(), method, index.bundle.Resolver, nil, nil, embeddedPureConfig()); ok || result.Status != apkloader.DalvikEmulationAbstained {
		t.Fatal("candidate was incorrectly treated as complete pure return")
	}
	locations := embeddedPrefixInvokeLines(method, &unit.class.Methods[0])
	if locations[4] != 7 || locations[8] != 9 {
		t.Fatalf("source invocation identity lost: %+v invokes=%+v raw=%+v", locations, unit.class.Methods[0].Invokes, method.RawInsns)
	}
	unit.class.Methods[0].Invokes[0].Method = "unrelated"
	if got := embeddedPrefixInvokeLines(method, &unit.class.Methods[0]); len(got) != 0 {
		t.Fatal("mismatched IR invented a source line")
	}
}

func TestEmbeddedStaticPrefixCancellationAndBudget(t *testing.T) {
	index, _ := embeddedPrefixFixture(t)
	method, _ := index.bundle.Resolver.Resolve("Lunrelated/Decode;->prefix()Ljava/lang/String;")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if values, steps := embeddedStaticPrefixValues(ctx, index, method, nil); len(values) != 0 || steps != 0 {
		t.Fatal("cancelled prefix executed")
	}
	index.foldSteps = embeddedFoldMaxSteps
	if values, _ := embeddedStaticPrefixValues(context.Background(), index, method, nil); len(values) != 0 || !index.foldBudgeted {
		t.Fatal("global prefix budget ignored")
	}
}

func TestEmbeddedPrefixResultLineDoesNotCrossControlFlow(t *testing.T) {
	for _, middle := range []string{":join", "nop", "const/4 v0, 0", ".catch Ljava/lang/Exception; {:a .. :b} :c"} {
		lines := strings.Split("invoke-static {}, Lx;->a()Ljava/lang/String;\n"+middle+"\nmove-result-object v1", "\n")
		if embeddedPrefixResultLine(lines, 1) != 0 {
			t.Fatalf("result crossed executable/control-flow separator %q", middle)
		}
	}
	if got := embeddedPrefixResultLine([]string{"invoke", ".line 5", "", "move-result-object v1"}, 1); got != 4 {
		t.Fatalf("metadata-separated result lost: %d", got)
	}
}

func TestEmbeddedStringPrefixKeepsOriginalLinesAndSelectedReturnUnknown(t *testing.T) {
	method := embeddedTestStringMethod("builder", nil, 2, 0, []uint16{0x0022, 0, 0x1070, 0, 0, 0x011a, 0, 0x206e, 1, 0x0010, 0x106e, 2, 0, 0x010c, 0x0071, 3, 0, 0x0111})
	method.References.Types[0] = "Ljava/lang/StringBuilder;"
	method.References.Strings[0] = "https://control.invalid/api"
	method.References.Methods[0] = apkloader.Method{ClassName: "Ljava/lang/StringBuilder;", MethodName: "<init>", ReturnType: "V"}
	method.References.Methods[1] = apkloader.Method{ClassName: "Ljava/lang/StringBuilder;", MethodName: "append", Parameters: []string{"Ljava/lang/String;"}, ReturnType: "Ljava/lang/StringBuilder;"}
	method.References.Methods[2] = apkloader.Method{ClassName: "Ljava/lang/StringBuilder;", MethodName: "toString", ReturnType: "Ljava/lang/String;"}
	method.References.Methods[3] = apkloader.Method{ClassName: "Ljava/lang/Runtime;", MethodName: "getRuntime", ReturnType: "Ljava/lang/Runtime;"}
	method.InvokeArgs = map[uint32][]uint16{2: {0}, 7: {0, 1}, 10: {0}}
	ir := []byte(`.class public Lunrelated/Decode;
.super Ljava/lang/Object;
.method public static builder()Ljava/lang/String;
.registers 2
new-instance v0, Ljava/lang/StringBuilder;
invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
const-string v1, "https://control.invalid/api"
invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
move-result-object v1
invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;
return-object v1
.end method
`)
	p := parser.NewSmaliParser(string(ir))
	class, err := p.Parse()
	if err != nil {
		t.Fatal(err)
	}
	m := &class.Methods[0]
	m.Body = p.Lines()[m.LineStart-1 : m.LineEnd]
	unit := embeddedCodeClass{ir: ir, class: class}
	index := &embeddedCodeIndex{bundle: &apkloader.OwnedDEXBundle{Resolver: apkloader.NewOwnedMethodResolver([]apkloader.OwnedDEXMethod{method})}}
	view, folds := foldEmbeddedStringPrefixes(context.Background(), index, unit, ir)
	if len(folds) != 1 || folds[0].line != 9 || folds[0].value != "https://control.invalid/api" {
		t.Fatalf("local candidate lost: %+v", folds)
	}
	if strings.Count(string(view), "\n") != strings.Count(string(ir), "\n") || !strings.Contains(string(view), "const-string v1, \"https://control.invalid/api\"\ninvoke-static {}, Ljava/lang/Runtime;") || !strings.Contains(string(ir), "move-result-object v1") {
		t.Fatal("original source locations, following unknown operation, or source immutability lost")
	}
	if !strings.Contains(folds[0].descriptor, "selected return unverified") {
		t.Fatal("prefix proof asserted a selected return")
	}
}
