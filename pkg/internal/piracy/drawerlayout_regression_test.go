package piracy

import (
	"context"
	"mega-analyzer/pkg/internal/types"
	"testing"
)

func TestDrawerLayoutUnlockConstantDoesNotHideRealModEvidence(t *testing.T) {
	d, err := NewDetectorFromFile(findPiracyConfigPathForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		content string
		want    bool
	}{
		{".field public static final LOCK_MODE_UNLOCKED:I = 0x0", false},
		{".field public static final LOCK_MODE_UNLOCKED:I = 0x0\nconst-string v0, \"premium_unlocked\"", true},
	} {
		r, err := d.Analyze(context.Background(), "classes6.dex!/smali/androidx/drawerlayout/widget/DrawerLayout.smali", []byte(tc.content), types.FileTypeSmali)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range r.Findings {
			found = found || f.Type == "mod"
		}
		if found != tc.want {
			t.Fatalf("mod=%v want=%v: %+v", found, tc.want, r)
		}
		if len(r.Observations) == 0 {
			t.Fatal("platform constant explanation lost")
		}
	}
}
