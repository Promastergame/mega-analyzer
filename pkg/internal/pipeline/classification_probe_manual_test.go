package pipeline

import (
	"os"
	"testing"

	"mega-analyzer/pkg/internal/filter"
)

// TestClassificationProbeManual checks how the classifier treats recovered
// container class paths. Manual probe: skipped unless MEGA_CLASS_PROBE=1.
func TestClassificationProbeManual(t *testing.T) {
	if os.Getenv("MEGA_CLASS_PROBE") == "" {
		t.Skip("MEGA_CLASS_PROBE not set")
	}
	f := filter.NewFilter()
	for _, p := range []string{
		"smali/androidx/drawerlayout/widget/DrawerLayout.smali",
		"smali/kotlin/io/FilesKt__UtilsKt.smali",
		"smali/com/google/android/material/internal/NavigationMenuPresenter.smali",
		"assets/eHBGlxrFwX (staged-stream-recovered)#code/androidx/drawerlayout/widget/DrawerLayout.smali",
		"assets/eHBGlxrFwX (staged-stream-recovered)#code/kotlin/io/FilesKt__UtilsKt.smali",
		"smali/com/shell/a/MainActivity.smali",
	} {
		c := f.ClassifyForPipeline(classificationPath(p))
		t.Logf("%-75s -> app=%v lib=%v", classificationPath(p), c.IsAppCode, c.IsLibrary)
	}
}
