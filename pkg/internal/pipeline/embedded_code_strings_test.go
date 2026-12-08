package pipeline

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/types"
)

func embeddedTestStringMethod(name string, parameters []string, registers, inputs uint16, code []uint16) apkloader.OwnedDEXMethod {
	return apkloader.OwnedDEXMethod{
		ClassName: "Lunrelated/Decode;", MethodName: name, Parameters: parameters,
		ReturnType: "Ljava/lang/String;", AccessFlags: 8, RegistersSize: registers, InsSize: inputs,
		CodeUnits: code, RawInsns: apkloader.DecodeMethodIR(code, nil),
		Code: &apkloader.CodeItem{RegistersSize: registers, InsSize: inputs, InsnsSize: uint32(len(code))},
		References: apkloader.DEXReferenceSnapshot{
			Strings: map[uint32]string{}, Types: map[uint32]string{},
			Methods: map[uint32]apkloader.Method{}, Fields: map[uint32]apkloader.Field{},
		},
	}
}

func embeddedTestStringMethods() []apkloader.OwnedDEXMethod {
	// substring(String, int) models a pure decoder with two concrete inputs.
	slice := embeddedTestStringMethod("slice", []string{"Ljava/lang/String;", "I"}, 2, 2, []uint16{0x206e, 0, 0x0010, 0x000c, 0x0011})
	slice.References.Methods[0] = apkloader.Method{ClassName: "Ljava/lang/String;", MethodName: "substring", Parameters: []string{"I"}, ReturnType: "Ljava/lang/String;"}
	slice.InvokeArgs = map[uint32][]uint16{0: {0, 1}}
	// suffix(String) is the original single-string shape; keep its cache key.
	suffix := embeddedTestStringMethod("suffix", []string{"Ljava/lang/String;"}, 3, 1, []uint16{0x001a, 0, 0x206e, 0, 0x0002, 0x010c, 0x0111})
	suffix.References.Strings[0] = "/api"
	suffix.References.Methods[0] = apkloader.Method{ClassName: "Ljava/lang/String;", MethodName: "concat", Parameters: []string{"Ljava/lang/String;"}, ReturnType: "Ljava/lang/String;"}
	suffix.InvokeArgs = map[uint32][]uint16{2: {2, 0}}
	constant := embeddedTestStringMethod("constant", nil, 1, 0, []uint16{0x001a, 0, 0x0011})
	constant.References.Strings[0] = "https://constant.invalid"
	return []apkloader.OwnedDEXMethod{slice, suffix, constant}
}

func embeddedTestFoldIndex() *embeddedCodeIndex {
	return &embeddedCodeIndex{
		bundle:    &apkloader.OwnedDEXBundle{Resolver: apkloader.NewOwnedMethodResolver(embeddedTestStringMethods())},
		foldCache: make(map[string]embeddedFoldCacheValue),
	}
}

func embeddedTestFoldUnit(body string) embeddedCodeClass {
	return embeddedCodeClass{path: "smali/unrelated/Caller.smali", ir: []byte(".class public Lunrelated/Caller;\n.super Ljava/lang/Object;\n.method public static probe()V\n.registers 32\n" + body + "\nreturn-void\n.end method\n")}
}

func TestEmbeddedStringFoldingTracksMultipleArgumentsMovesAndChains(t *testing.T) {
	unit := embeddedTestFoldUnit("const-string v1, \"xxhttps://example.invalid\"\n" +
		"move-object/from16 v10, v1\n" +
		"const/4 v2, 2\nmove/from16 v11, v2\n.line 4\n" +
		"invoke-static/range {v10 .. v11}, Lunrelated/Decode;->slice(Ljava/lang/String;I)Ljava/lang/String;\n" +
		".line 5\nmove-result-object v3\n" +
		"move-object/16 v4, v3\n" +
		"invoke-static {v4}, Lunrelated/Decode;->suffix(Ljava/lang/String;)Ljava/lang/String;\nmove-result-object v5")
	original := append([]byte(nil), unit.ir...)
	index := embeddedTestFoldIndex()
	view, folds := foldEmbeddedStringCalls(context.Background(), index, unit)
	if len(folds) != 2 || folds[0].value != "https://example.invalid" || folds[1].value != "https://example.invalid/api" {
		t.Fatalf("constant argument flow was not folded: %+v", folds)
	}
	if !bytes.Equal(unit.ir, original) || !bytes.Contains(view, []byte("const-string v5, \"https://example.invalid/api\"")) {
		t.Fatal("source DEX view changed or replacement did not reach the result register")
	}
	if value := index.foldCache["Lunrelated/Decode;->suffix(Ljava/lang/String;)Ljava/lang/String;\x00https://example.invalid"]; !value.ok || value.value != folds[1].value {
		t.Fatal("legacy single-string cache key used by native recovery was lost")
	}
	steps := index.foldSteps
	_, cached := foldEmbeddedStringCalls(context.Background(), index, unit)
	if len(cached) != 2 || index.foldSteps != steps || cached[0].steps != 0 {
		t.Fatal("equivalent call arguments did not reuse the bounded cache")
	}
}

func TestEmbeddedStringFoldingResolvesStaticArguments(t *testing.T) {
	index := embeddedTestFoldIndex()
	index.bundle.Statics = apkloader.NewOwnedStaticResolver(map[string]apkloader.OwnedStaticValue{
		"Lunrelated/Config;->host:Ljava/lang/String;": {Kind: apkloader.StaticString, String: "xxhttps://decoded.invalid", Transformed: true},
		"Lunrelated/Config;->skip:I":                  {Kind: apkloader.StaticIntegral, Int64: 2},
	})
	unit := embeddedTestFoldUnit("sget-object v0, Lunrelated/Config;->host:Ljava/lang/String;\n" +
		"sget v1, Lunrelated/Config;->skip:I\n" +
		"invoke-static {v0, v1}, Lunrelated/Decode;->slice(Ljava/lang/String;I)Ljava/lang/String;\nmove-result-object v2")
	view, folds := foldEmbeddedStringCalls(context.Background(), index, unit)
	if len(folds) != 2 || folds[0].source != "reconstructed_static_field" || folds[1].value != "https://decoded.invalid" {
		t.Fatalf("static field did not reach the actual argument: %+v", folds)
	}
	if !bytes.Contains(view, []byte(`const-string v2, "https://decoded.invalid"`)) {
		t.Fatal("decrypted return did not reach detector view")
	}
	unit = embeddedTestFoldUnit("sget-object v0, Lunrelated/Config;->host:Ljava/lang/String;\n" +
		"sget-object v0, Lunrelated/Config;->unknown:Ljava/lang/String;\n" +
		"invoke-static {v0}, Lunrelated/Decode;->suffix(Ljava/lang/String;)Ljava/lang/String;\nmove-result-object v2")
	_, folds = foldEmbeddedStringCalls(context.Background(), index, unit)
	if len(folds) != 1 || folds[0].descriptor != "Lunrelated/Config;->host:Ljava/lang/String;" {
		t.Fatalf("unresolved field retained stale argument: %+v", folds)
	}
}

func TestEmbeddedFoldsRetainNetworkSourceLines(t *testing.T) {
	p := &Pipeline{result: types.NewAnalysisResult("")}
	analysis := &types.FileAnalysis{Path: "recovered_code/stage.dex#code/app/Config.smali"}
	unit := embeddedCodeClass{class: &types.SmaliClass{Name: "app.Config"}}
	folds := []embeddedFold{{value: "https://decoded.invalid/api", descriptor: "Lapp/Decoder;->a()Ljava/lang/String;", line: 37}}
	p.attachEmbeddedFolds(analysis, unit, folds)
	if len(analysis.NetworkReferences) != 1 || analysis.NetworkReferences[0].Line != 37 || !analysis.NetworkReferences[0].Recovered || analysis.NetworkReferences[0].URL != folds[0].value {
		t.Fatalf("network provenance missing: %+v", analysis.NetworkReferences)
	}
}

func TestEmbeddedStringFoldingHandlesEscapesAndParameterRegisterAliases(t *testing.T) {
	index := embeddedTestFoldIndex()
	unit := embeddedTestFoldUnit("const-string v0, \"a\\\"#b\\\\c\"\n" +
		"invoke-static {v0}, Lunrelated/Decode;->suffix(Ljava/lang/String;)Ljava/lang/String; # trailing comment\nmove-result-object v1")
	_, folds := foldEmbeddedStringCalls(context.Background(), index, unit)
	if len(folds) != 1 || folds[0].value != "a\"#b\\c/api" {
		t.Fatalf("quoted literal/comment was not decoded correctly: %+v", folds)
	}
	// In a static method with two incoming words, p0 and v3 are aliases.
	unit.ir = []byte(".method public static caller(J)V\n.registers 5\nconst-string p0, \"first\"\nconst-string v3, \"second\"\n" +
		"invoke-static {p0}, Lunrelated/Decode;->suffix(Ljava/lang/String;)Ljava/lang/String;\nmove-result-object v0\n.end method")
	_, folds = foldEmbeddedStringCalls(context.Background(), index, unit)
	if len(folds) != 1 || folds[0].value != "second/api" {
		t.Fatalf("parameter register alias retained a stale constant: %+v", folds)
	}
}

func TestEmbeddedStringFoldingAbstainsAcrossUnknownEffectsAndControlFlow(t *testing.T) {
	for _, interruption := range []string{
		":join",
		"if-eqz v1, :join\n:join",
		"goto :join\n:join",
		"packed-switch v1, :switch",
		".catch Ljava/lang/Exception; {:start .. :end} :handler\n:handler",
		"move-result-object v0",
		"move-object v0, v9",
		"sget-object v0, Lunrelated/Other;->value:Ljava/lang/String;",
		"new-instance v0, Ljava/lang/String;",
		"invoke-static {v0}, Lunrelated/Other;->mutate(Ljava/lang/Object;)V",
		"const-class v0, Lunrelated/Other;",
		"move v0, v9",
	} {
		t.Run(interruption, func(t *testing.T) {
			unit := embeddedTestFoldUnit("const-string v0, \"hidden\"\n" + interruption + "\n" +
				"invoke-static {v0}, Lunrelated/Decode;->suffix(Ljava/lang/String;)Ljava/lang/String;\nmove-result-object v2")
			view, folds := foldEmbeddedStringCalls(context.Background(), embeddedTestFoldIndex(), unit)
			if len(folds) != 0 || !bytes.Equal(view, unit.ir) {
				t.Fatalf("unproven argument folded across %q: %+v", interruption, folds)
			}
		})
	}
	for _, interruption := range []string{"nop", ":join", "const/4 v4, 1"} {
		unit := embeddedTestFoldUnit("const-string v0, \"hidden\"\ninvoke-static {v0}, Lunrelated/Decode;->suffix(Ljava/lang/String;)Ljava/lang/String;\n" + interruption + "\nmove-result-object v2")
		if _, folds := foldEmbeddedStringCalls(context.Background(), embeddedTestFoldIndex(), unit); len(folds) != 0 {
			t.Fatalf("stale pending invoke result survived executable instruction %q", interruption)
		}
	}
	for _, resultInstruction := range []string{"move-result", "move-result-wide", "move-result-pseudo-object"} {
		unit := embeddedTestFoldUnit("const-string v0, \"hidden\"\ninvoke-static {v0}, Lunrelated/Decode;->suffix(Ljava/lang/String;)Ljava/lang/String;\n" + resultInstruction + " v2\n" +
			"invoke-static {v0}, Lunrelated/Decode;->suffix(Ljava/lang/String;)Ljava/lang/String;\nmove-result-object v3")
		if _, folds := foldEmbeddedStringCalls(context.Background(), embeddedTestFoldIndex(), unit); len(folds) != 0 {
			t.Fatalf("stale values survived mismatched result instruction %q", resultInstruction)
		}
	}
}

func TestEmbeddedStringFoldingOnlyEvaluatesPureCalls(t *testing.T) {
	method := embeddedTestStringMethod("impure", []string{"Ljava/lang/String;"}, 1, 1, []uint16{0x0071, 0, 0, 0x000c, 0x0011})
	method.References.Methods[0] = apkloader.Method{ClassName: "Ljava/lang/Runtime;", MethodName: "getRuntime", ReturnType: "Ljava/lang/Runtime;"}
	index := embeddedTestFoldIndex()
	index.bundle.Resolver = apkloader.NewOwnedMethodResolver([]apkloader.OwnedDEXMethod{method})
	unit := embeddedTestFoldUnit("const-string v0, \"hidden\"\ninvoke-static {v0}, " + method.Descriptor() + "\nmove-result-object v1")
	if _, folds := foldEmbeddedStringCalls(context.Background(), index, unit); len(folds) != 0 {
		t.Fatal("host-effect call was admitted as a string decoder")
	}
}

func TestEmbeddedStringFoldingBudgetAndCancellation(t *testing.T) {
	unit := embeddedTestFoldUnit("invoke-static {}, Lunrelated/Decode;->constant()Ljava/lang/String;\nmove-result-object v0")
	index := embeddedTestFoldIndex()
	index.foldSteps = embeddedFoldMaxSteps - 1
	if _, folds := foldEmbeddedStringCalls(context.Background(), index, unit); len(folds) != 0 || !index.foldBudgeted || index.foldSteps > embeddedFoldMaxSteps {
		t.Fatalf("remaining global step budget not enforced: steps=%d budgeted=%v folds=%+v", index.foldSteps, index.foldBudgeted, folds)
	}
	index = embeddedTestFoldIndex()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, folds := foldEmbeddedStringCalls(ctx, index, unit); len(folds) != 0 || index.foldSteps != 0 {
		t.Fatal("cancelled string folding still evaluated sample code")
	}
	var body strings.Builder
	for i := 0; i < embeddedFoldMaxSites+1; i++ {
		body.WriteString("invoke-static {}, Lunrelated/Decode;->constant()Ljava/lang/String;\nmove-result-object v0\n")
	}
	index = embeddedTestFoldIndex()
	if _, folds := foldEmbeddedStringCalls(context.Background(), index, embeddedTestFoldUnit(body.String())); len(folds) != embeddedFoldMaxSites || !index.foldBudgeted {
		t.Fatalf("per-class site budget not enforced: folds=%d budgeted=%v", len(folds), index.foldBudgeted)
	}
	body.Reset()
	for i := 0; i < embeddedFoldMaxRegisters+1; i++ {
		fmt.Fprintf(&body, "const v%d, %d\n", i, i)
	}
	body.WriteString("invoke-static {v0}, Lunrelated/Decode;->suffix(Ljava/lang/String;)Ljava/lang/String;\nmove-result-object v1")
	index = embeddedTestFoldIndex()
	if _, folds := foldEmbeddedStringCalls(context.Background(), index, embeddedTestFoldUnit(body.String())); len(folds) != 0 || !index.foldBudgeted {
		t.Fatal("constant register-state budget not enforced")
	}
}

func TestEmbeddedStringFoldingSeparatesTypedCacheArguments(t *testing.T) {
	integer := []apkloader.OwnedStaticValue{{Kind: apkloader.StaticIntegral, Int64: 12}}
	literal := []apkloader.OwnedStaticValue{{Kind: apkloader.StaticString, String: "12"}}
	a := []apkloader.OwnedStaticValue{{Kind: apkloader.StaticString, String: "a"}, {Kind: apkloader.StaticString, String: "bc"}}
	b := []apkloader.OwnedStaticValue{{Kind: apkloader.StaticString, String: "ab"}, {Kind: apkloader.StaticString, String: "c"}}
	if embeddedFoldCallKey("test", integer) == embeddedFoldCallKey("test", literal) || embeddedFoldCallKey("test", a) == embeddedFoldCallKey("test", b) {
		t.Fatal("call cache conflates distinct typed/length-delimited arguments")
	}
}

// This optional regression check reads a caller-supplied local fixture as
// data. No sample program, JNI library, or network endpoint is executed.
func TestEmbeddedStringFoldingExternalDEX(t *testing.T) {
	path := os.Getenv("MEGA_TEST_DEX")
	if path == "" {
		t.Skip("set MEGA_TEST_DEX to a local DEX fixture")
	}
	expected, err := strconv.Atoi(os.Getenv("MEGA_TEST_FOLDS"))
	if err != nil || expected < 0 {
		t.Fatal("MEGA_TEST_FOLDS must be the expected decoded call-site count")
	}
	data, err := readEmbeddedCodeFile(path, embeddedCodeMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	index, err := newEmbeddedDEXIndex(context.Background(), data, "fixture.dex", false)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, unit := range index.classes {
		_, folds := foldEmbeddedStringCalls(context.Background(), index, unit)
		count += len(folds)
	}
	if count != expected || index.foldBudgeted {
		t.Fatalf("decoded %d calls, expected %d; budgeted=%v steps=%d", count, expected, index.foldBudgeted, index.foldSteps)
	}
	t.Logf("decoded %d calls in %d classes with %d pure Dalvik steps", count, len(index.classes), index.foldSteps)
}
