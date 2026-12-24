package pipeline

import (
	"bytes"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

// setBackground in ordinary activity/UI setup (e.g. Ren'Py's
// PythonSDLActivity onCreate) is not overlay evidence, even when the
// same file also adds a view through WindowManager.
func TestOverlaySetBackgroundInOnCreateNotFlagged(t *testing.T) {
	source := ".method protected onCreate()V\n" +
		"    invoke-interface {v0,v1,v2}, Landroid/view/WindowManager;->addView(Landroid/view/View;Landroid/view/ViewGroup$LayoutParams;)V\n" +
		"    invoke-virtual {v0,v1}, Landroid/view/View;->setBackground(Landroid/graphics/drawable/Drawable;)V\n" +
		"    return-void\n.end method"
	data := []byte(source)
	ctx := &FileDetectContext{Path: "PythonSDLActivity.smali", Content: data, ContentLower: bytes.ToLower(data), FileType: types.FileTypeSmali, IsAppCode: true, LineOffsets: types.NewLineOffsets(data)}
	file := &types.FileAnalysis{Path: ctx.Path}
	NewOverlayDetector().Detect(ctx, file)
	for _, match := range file.Matches {
		if strings.Contains(match.Context, "View manipulation in overlay context") {
			t.Fatalf("setBackground alone produced overlay view-manipulation finding: %+v", match)
		}
	}
}
