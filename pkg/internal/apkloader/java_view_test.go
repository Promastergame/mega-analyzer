package apkloader

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/testutil"
)

func TestGenerateJavaClass(t *testing.T) {
	src := `.class public Lcom/example/J;
.super Ljava/lang/Object;
.field private count:I
.method public static add(II)I
    .registers 3
    add-int v0, v1, v2
    return v0
.end method
.method public run()V
    .registers 2
    const/4 v0, 0
    :loop
    if-ge v0, v0, :done
    add-int/lit8 v0, v0, 1
    goto :loop
    :done
    return-void
.end method
`
	dex, _, err := AssembleSmaliText("J.smali", src, 0)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	p, err := ParseDEXBytes(dex)
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	cls := p.FindClassByName("Lcom/example/J;")
	if cls == nil {
		t.Fatal("class missing")
	}
	got := GenerateJavaClass(cls, p)
	for _, want := range []string{
		"package com.example;",
		"public class J {",
		"int count;",
		"int add(int arg0, int arg1)",
		"return v0;",
		"void run()",
		"while",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("java view missing %q\n%s", want, got)
		}
	}
	if !strings.Contains(got, "Smali is authoritative") {
		t.Error("missing authority disclaimer")
	}
}

func TestJavaViewResolvesDEXReferences(t *testing.T) {
	src := `.class public Lcom/example/Refs;
.super Ljava/lang/Object;
.method public static run()V
    .registers 2
    const-string v0, "hello\\nworld"
    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
    return-void
.end method
`
	dex, _, err := AssembleSmaliText("Refs.smali", src, 0)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	parser, err := ParseDEXBytes(dex)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := GenerateJavaClass(parser.FindClassByName("Lcom/example/Refs;"), parser)
	for _, want := range []string{
		`System.loadLibrary("hello\\nworld")`,
		"public static void run()",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("resolved Java view missing %q\\n%s", want, got)
		}
	}
	for _, bad := range []string{"method_", "0x"} {
		if strings.Contains(got, bad) {
			t.Errorf("resolved Java view still contains %q\\n%s", bad, got)
		}
	}
}

func TestJavaViewWideParameterNames(t *testing.T) {
	src := `.class public Lcom/example/Wide;
.super Ljava/lang/Object;
.method public static take(JD)V
    .registers 5
    return-void
.end method
`
	dex, _, err := AssembleSmaliText("Wide.smali", src, 0)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	parser, err := ParseDEXBytes(dex)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := GenerateJavaClass(parser.FindClassByName("Lcom/example/Wide;"), parser)
	if !strings.Contains(got, "take(long arg0, double arg1)") {
		t.Fatalf("wide parameter signature missing\\n%s", got)
	}
}

func javaViewOfClass(t *testing.T, name, src string) string {
	t.Helper()
	dex, _, err := AssembleSmaliText(name+".smali", src, 0)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	parser, err := ParseDEXBytes(dex)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	class := parser.FindClassByName("Lcom/example/" + name + ";")
	if class == nil {
		t.Fatal("class missing")
	}
	return GenerateJavaClass(class, parser)
}

func TestJavaViewCallsFieldsAndConversions(t *testing.T) {
	got := javaViewOfClass(t, "Calls", `.class public Lcom/example/Calls;
.super Ljava/lang/Object;
.field public static COUNT:I
.field private name:Ljava/lang/String;
.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method
.method public build(J)V
    .registers 10
    new-instance v0, Ljava/lang/StringBuilder;
    const-string v1, "coins="
    invoke-direct {v0, v1}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V
    const/4 v1, 3
    sput v1, Lcom/example/Calls;->COUNT:I
    sget v2, Lcom/example/Calls;->COUNT:I
    iput-object v0, p0, Lcom/example/Calls;->name:Ljava/lang/String;
    int-to-float v3, v2
    neg-int v4, v2
    invoke-virtual {p0, v3, v4, p1}, Lcom/example/Calls;->take(FIJ)I
    move-result v5
    filled-new-array {v5, v4}, [I
    move-result-object v6
    return-void
.end method
.method public take(FIJ)I
    .registers 6
    const/4 v0, 1
    return v0
.end method
`)
	for _, want := range []string{
		"public Calls() {",
		"super();",
		`v0 = new StringBuilder("coins=");`,
		"Calls.COUNT = v1;",
		"v2 = Calls.COUNT;",
		"this.name = v0;",
		"v3 = (float) v2;",
		"v4 = -v2;",
		"v6 = new int[]{this.take(v3, v4, arg0), v4};",
		"public int take(float arg0, int arg1, long arg2)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Java view missing %q\n%s", want, got)
		}
	}
}

// The allocation and its constructor can land in different blocks when the
// arguments need a branch; neither instruction may disappear then.
func TestJavaViewKeepsAllocationAcrossBlocks(t *testing.T) {
	got := javaViewOfClass(t, "Picker", `.class public Lcom/example/Picker;
.super Ljava/lang/Object;
.method public static pick(I)V
    .registers 3
    new-instance v0, Ljava/lang/StringBuilder;
    if-eqz p0, :other
    const-string v1, "a"
    goto :join
    :other
    const-string v1, "b"
    :join
    invoke-direct {v0, v1}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V
    return-void
.end method
`)
	for _, want := range []string{"v0 = new StringBuilder();", `v1 = "a";`, `v1 = "b";`, "v0.<init>(v1);"} {
		if !strings.Contains(got, want) {
			t.Errorf("Java view missing %q\n%s", want, got)
		}
	}
}

func TestJavaViewLiteralsFollowTheirUses(t *testing.T) {
	got := javaViewOfClass(t, "Literals", `.class public Lcom/example/Literals;
.super Ljava/lang/Object;
.method public static sized(Landroid/graphics/Paint;)V
    .registers 3
    const v0, 1115684864
    invoke-virtual {p0, v0}, Landroid/graphics/Paint;->setTextSize(F)V
    const/4 v1, 0
    invoke-virtual {p0, v1}, Landroid/graphics/Paint;->setTypeface(Landroid/graphics/Typeface;)V
    return-void
.end method
.method public static ok()Z
    .registers 1
    const/4 v0, 1
    return v0
.end method
`)
	for _, want := range []string{"arg0.setTextSize(64.0f);", "arg0.setTypeface(null);", "v0 = true;"} {
		if !strings.Contains(got, want) {
			t.Errorf("Java view missing %q\n%s", want, got)
		}
	}
}

func TestJavaViewKeepsCatchHandlers(t *testing.T) {
	got := javaViewOfClass(t, "Loader", `.class public Lcom/example/Loader;
.super Ljava/lang/Object;
.method public static ping()I
    .registers 2
    :try_start_0
    invoke-static {}, Lcom/example/Native;->ping()I
    move-result v0
    :try_end_0
    return v0
    :catch_0
    move-exception v0
    const/4 v1, -1
    return v1
    .catch Ljava/lang/UnsatisfiedLinkError; {:try_start_0 .. :try_end_0} :catch_0
.end method
`)
	for _, want := range []string{"v0 = Native.ping();", "/* catch UnsatisfiedLinkError */ {", "v0 = e;", "return v1;"} {
		if !strings.Contains(got, want) {
			t.Errorf("Java view missing %q\n%s", want, got)
		}
	}
}

func TestJavaViewClassDeclarationIgnoresAccSuper(t *testing.T) {
	// 0x20 is ACC_SUPER on a class but ACC_SYNCHRONIZED on a method.
	got := GenerateJavaClass(&ClassDef{
		ClassName: "Lcom/example/Foo;", AccessFlags: 0x21, SuperClass: "Ljava/lang/Object;",
		Interfaces: []string{"Ljava/lang/Runnable;"},
	}, &DEXParser{})
	if !strings.Contains(got, "public class Foo implements Runnable {") || strings.Contains(got, "synchronized") {
		t.Fatalf("unexpected class declaration\n%s", got)
	}
}

func TestJavaViewSidecars(t *testing.T) {
	dir := testutil.TempDir(t)
	apk := filepath.Join(dir, "in.apk")
	writeJavaTestAPK(t, apk)
	out := filepath.Join(dir, "decoded")
	e := NewExtractor()
	if _, err := e.DecodeAPK(context.Background(), apk, DecodeOptions{
		OutputDir: out, NoResources: true, DexBackend: DecompileBackendNative, JavaView: true,
	}); err != nil {
		t.Fatalf("decode: %v", err)
	}
	javaFiles := 0
	_ = filepath.WalkDir(out, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".java") {
			javaFiles++
		}
		return nil
	})
	if javaFiles == 0 {
		t.Fatal("no .java sidecars emitted")
	}
}

func writeJavaTestAPK(t *testing.T, apk string) {
	t.Helper()
	dex, _, err := AssembleSmaliText("J.smali", `.class public Lj/J;
.super Ljava/lang/Object;
.method public static f()I
    .registers 1
    const/4 v0, 3
    return v0
.end method
`, 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(apk)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := zip.NewWriter(f)
	defer w.Close()
	fw, err := w.Create("classes.dex")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(dex); err != nil {
		t.Fatal(err)
	}
}
