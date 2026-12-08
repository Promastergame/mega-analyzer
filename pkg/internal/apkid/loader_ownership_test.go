package apkid

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
)

func TestLoaderOwnershipKeepsSDKInventoryAndAppConstruction(t *testing.T) {
	rule := &Rule{ID: "manipulator.path_class_loader", Category: CategoryManipulator}
	for _, tc := range []struct {
		owner, instruction string
		observation        bool
	}{
		{"Lcom/google/android/gms/dynamite/Loader;", "invoke-direct {v0, v1, v2}, Ldalvik/system/PathClassLoader;-><init>(Ljava/lang/String;Ljava/lang/ClassLoader;)V", true},
		{"Lapp/Loader;", "const-string v0, \"Ldalvik/system/PathClassLoader;\"", true},
		{"Lapp/Loader;", "invoke-direct {v0, v1, v2}, Ldalvik/system/PathClassLoader;-><init>(Ljava/lang/String;Ljava/lang/ClassLoader;)V", false},
	} {
		ir := ".class public " + tc.owner + "\n.super Ljava/lang/Object;\n.method public run()V\n" + tc.instruction + "\nreturn-void\n.end method"
		hits := attributeLoaderMatches(context.Background(), []EvalResult{{Rule: rule}}, "smali", []byte(ir))
		if len(hits) != 1 || (hits[0].ObservationReason != "") != tc.observation {
			t.Fatalf("owner=%s hits=%+v", tc.owner, hits)
		}
		if !tc.observation && !strings.Contains(hits[0].Evidence, tc.owner) {
			t.Fatal("app witness missing")
		}
	}
}

func TestDEXLoaderOwnershipUsesDecodedConstructors(t *testing.T) {
	for _, tc := range []struct {
		owner     string
		inventory bool
	}{
		{"Lcom/google/android/gms/dynamite/Loader;", true},
		{"Lapp/Loader;", false},
	} {
		source := ".class public " + tc.owner + "\n.super Ljava/lang/Object;\n.method public static run()V\n.locals 3\nnew-instance v0, Ldalvik/system/PathClassLoader;\nconst-string v1, \"plugin.dex\"\nconst/4 v2, 0x0\ninvoke-direct {v0, v1, v2}, Ldalvik/system/PathClassLoader;-><init>(Ljava/lang/String;Ljava/lang/ClassLoader;)V\nreturn-void\n.end method"
		data, _, err := apkloader.AssembleSmaliText("Loader.smali", source, 0)
		if err != nil {
			t.Fatal(err)
		}
		result, err := Scan(writeFakeAPK(t, map[string][]byte{"classes55.dex": data}))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, match := range result.Matches {
			if match.ID != "manipulator.path_class_loader" {
				continue
			}
			found = true
			if (match.ObservationReason != "") != tc.inventory {
				t.Fatalf("owner=%s match=%+v", tc.owner, match)
			}
		}
		if !found {
			t.Fatalf("DEX loader disappeared for %s", tc.owner)
		}
	}
}

func TestSDKLoaderAndR8DoNotInflateAPKiDScore(t *testing.T) {
	for _, tc := range []struct {
		owner     string
		wantScore int
	}{
		{"Lcom/google/android/gms/dynamite/Loader;", 0},
		{"Lapp/Loader;", 2},
	} {
		dir := t.TempDir()
		code := ".class public " + tc.owner + "\n.super Ljava/lang/Object;\n# $$ExternalSyntheticLambda\n.method public run()V\n.locals 3\ninvoke-direct {v0, v1, v2}, Ldalvik/system/PathClassLoader;-><init>(Ljava/lang/String;Ljava/lang/ClassLoader;)V\nreturn-void\n.end method"
		if err := os.WriteFile(filepath.Join(dir, "Loader.smali"), []byte(code), 0600); err != nil {
			t.Fatal(err)
		}
		r, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		if r.Score != tc.wantScore {
			t.Fatalf("%s score=%d want=%d: %+v", tc.owner, r.Score, tc.wantScore, r.Matches)
		}
		observed := false
		for _, m := range r.Matches {
			observed = observed || m.ID == "manipulator.path_class_loader" && m.ObservationReason != ""
		}
		if observed != (tc.wantScore == 0) {
			t.Fatalf("ownership observation=%v: %+v", observed, r.Matches)
		}
	}
}
