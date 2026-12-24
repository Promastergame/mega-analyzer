package pipeline

import (
	"bytes"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

// A presence-only hit on the .super declaration line (no enclosing
// method) must be retired when the class-wide AST pass finds no
// high-severity loader — the DynamiteModule delegate shape.
func TestSuppressPresenceDynLoadOnClassHeaderLine(t *testing.T) {
	code := ".class public LRJ0;\n" +
		".super Ldalvik/system/PathClassLoader;\n" +
		".method public constructor <init>(Ljava/lang/String;Ljava/lang/ClassLoader;)V\n" +
		"    invoke-direct {p0, p1, p2}, Ldalvik/system/PathClassLoader;-><init>(Ljava/lang/String;Ljava/lang/ClassLoader;)V\n" +
		"    return-void\n" +
		".end method\n"
	class := parseCryptoFixture(t, code)
	data := []byte(code)
	ctx := &FileDetectContext{Path: "classes3.dex!/smali/RJ0.smali", Content: data, ContentLower: bytes.ToLower(data), FileType: types.FileTypeSmali, IsAppCode: true, LineOffsets: types.NewLineOffsets(data), Class: class}
	analysis := &types.FileAnalysis{Path: ctx.Path}
	analysis.Matches = append(analysis.Matches, types.Match{
		SourceLocation: types.SourceLocation{File: ctx.Path, Line: 2},
		Categorized:    types.Categorized{Category: types.CategoryDynamicLoad},
		Pattern:        "pathclassloader",
		Text:           "pathclassloader",
		Context:        "PathClassLoader reference",
	})
	suppressPresenceOnlyDynamicLoad(ctx, analysis)
	for _, m := range analysis.Matches {
		if m.Category == types.CategoryDynamicLoad && m.EvidenceType != dynLoadEvidenceAST {
			t.Fatalf("header presence match survived class-wide AST refutation: %+v", m)
		}
	}
}
