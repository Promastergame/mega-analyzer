package parser

import "testing"

func TestSignatureOnlyPreservesDeclarationsWithoutDecodingBody(t *testing.T) {
	source := `.class public Landroidx/example/Helper;
.super Ljava/lang/Object;
.field public static final KEY:Ljava/lang/String; = "marker"
.method public static work(Ljava/lang/String;)V
    .registers 2
    const-string v0, "inside"
    invoke-static {v0}, Lapp/Target;->send(Ljava/lang/String;)V
    return-void
.end method
`
	full, _ := NewSmaliParser(source).Parse()
	leaf, _ := NewSmaliParser(source).ParseSignatures()
	if leaf.Name != full.Name || leaf.SuperClass != full.SuperClass || len(leaf.Fields) != 1 || len(leaf.Methods) != 1 {
		t.Fatalf("lost declaration: %+v", leaf)
	}
	a, b := leaf.Methods[0], full.Methods[0]
	if a.FullSignature(leaf.Name) != b.FullSignature(full.Name) || a.LineStart != b.LineStart || a.LineEnd != b.LineEnd || a.Access != b.Access {
		t.Fatal("signature or source range changed")
	}
	if len(a.Body) > 0 || len(a.Invokes) > 0 || len(a.StringConsts) > 0 || len(a.Instructions) > 0 || len(b.Invokes) != 1 {
		t.Fatal("leaf unexpectedly decoded executable body")
	}
}
