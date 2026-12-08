package piracy

import (
	"context"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/configs"
	"mega-analyzer/pkg/internal/types"
)

func TestXposedRegexRequiresWordBoundary(t *testing.T) {
	d, err := NewDetectorFromBytes(configs.PiracySites())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"ExposedDropdownMenu", false}, {"SecurityChecker$checkXposed", false},
		{"XposedBridge", true}, {"de.robv.android.xposed.XposedBridge", true},
	} {
		r, err := d.Analyze(context.Background(), "App.smali", []byte(tc.text), types.FileTypeSmali)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range r.Findings {
			found = found || strings.EqualFold(f.Source, "Xposed Framework") || strings.EqualFold(f.Source, "Xposed")
		}
		if found != tc.want {
			t.Fatalf("Xposed=%v want=%v on %q: %+v", found, tc.want, tc.text, r.Findings)
		}
	}
}
