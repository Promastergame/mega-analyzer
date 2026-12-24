package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestResourceDetectorDoesNotTreatExecutableClassNamesAsResources(t *testing.T) {
	for _, name := range []string{"JConfig$PRO_OPB.smali", "JConfig$PRO_COL_CRASH.smali", "PremiumActivity.smali", "Purchase.smali"} {
		t.Run(name, func(t *testing.T) {
			path := "recovered_code/payload.dex#code/com/example/" + name
			ctx := createDetectorCtx(path, []byte(".class public Lcom/example/Config;"), types.FileTypeSmali)
			analysis := types.NewFileAnalysis(path, types.FileTypeSmali, 0)
			NewResourceDetector().Detect(ctx, analysis)
			if len(analysis.Matches) != 0 {
				t.Fatalf("class filename was treated as a resource: %+v", analysis.Matches)
			}
		})
	}
	for _, path := range []string{"res/drawable/pro_badge.png", "res/layout/premium_feature.xml", "assets/paid/chapter.json"} {
		t.Run(path, func(t *testing.T) {
			ctx := createDetectorCtx(path, []byte("resource"), types.FileTypeResource)
			analysis := types.NewFileAnalysis(path, types.FileTypeResource, 0)
			NewResourceDetector().Detect(ctx, analysis)
			if len(analysis.Matches) != 1 || analysis.Matches[0].Category != types.CategoryResource || analysis.Matches[0].IsCritical {
				t.Fatalf("real resource filename not inventoried correctly: %+v", analysis.Matches)
			}
		})
	}
}

func TestManifestPermissionInventoryIsNotDuplicatedAsPrivileged(t *testing.T) {
	content := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app">
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.READ_PHONE_STATE"/>
  <uses-permission android:name="android.permission.DUMP"/>
  <application/>
</manifest>`
	ctx := createDetectorCtx("AndroidManifest.xml", []byte(content), types.FileTypeXML)
	analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(content)))
	NewManifestInfoDetector().Detect(ctx, analysis)
	NewVulnManifestDetector().Detect(ctx, analysis)
	phone, privileged := 0, 0
	for _, match := range analysis.Matches {
		if match.Text == "android.permission.READ_PHONE_STATE" {
			phone++
			if match.Category != types.CategoryManifestPermission || match.Line != 3 {
				t.Fatalf("runtime permission has incorrect category/location: %+v", match)
			}
		}
		if match.Category == types.CategoryPrivilegedPermission {
			privileged++
			if match.Text != "android.permission.DUMP" || match.Line != 4 {
				t.Fatalf("incorrect privileged permission category/location: %+v", match)
			}
		}
	}
	if phone != 1 || privileged != 1 {
		t.Fatalf("permission inventory phone=%d privileged=%d, want 1 each: %+v", phone, privileged, analysis.Matches)
	}
}

func TestManifestPrivilegedPermissionNamesAreCaseSensitive(t *testing.T) {
	for _, match := range runManifestDetect(t, `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app"><uses-permission android:name="android.permission.dump"/><application/></manifest>`) {
		if match.Category == types.CategoryPrivilegedPermission {
			t.Fatalf("lowercase lookalike was identified as platform privileged permission: %+v", match)
		}
	}
}
