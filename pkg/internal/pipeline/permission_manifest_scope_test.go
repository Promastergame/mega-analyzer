package pipeline

import (
	"fmt"
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/types"
)

func TestPermissionProfilesDoNotLeakToEmptyNestedManifestsOrFilterLog(t *testing.T) {
	engine := NewPermissionRiskEngine()
	r := types.NewAnalysisResult("fixture.apk")
	for i := 0; i < 13; i++ {
		path, data := "AndroidManifest.xml", permissionLineManifest()
		if i > 0 {
			path = fmt.Sprintf("res/values/decoy%d.xml/AndroidManifest.xml", i)
			data = []byte(`<manifest package="decoy"><application/></manifest>`)
		}
		ctx := createDetectorCtx(path, data, types.FileTypeXML)
		file := types.NewFileAnalysis(path, types.FileTypeXML, int64(len(data)))
		engine.Detect(ctx, file)
		if i > 0 && len(file.Matches) != 0 {
			t.Fatalf("empty manifest inherited outer declarations: %s: %+v", path, file.Matches)
		}
		r.Files[path] = file
	}
	p := &Pipeline{result: r, config: &config.Config{FPFilter: config.FPFilterConfig{Enabled: true, MinScore: .55}}}
	p.runFPFilter()
	if len(r.FPFilterResults.SuppressedFindings) != 0 || len(r.FPFilterResults.ClassifiedFindings) != 1 {
		t.Fatalf("empty nested manifests manufactured duplicate filter records: %+v", r.FPFilterResults)
	}
}

func TestPermissionProfilesDoNotComposeAcrossDifferentManifests(t *testing.T) {
	engine := NewPermissionRiskEngine()
	for i, permissions := range [][]string{{"READ_SMS"}, {"RECEIVE_BOOT_COMPLETED", "INTERNET"}} {
		data := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture">`
		for _, permission := range permissions {
			data += `<uses-permission android:name="android.permission.` + permission + `"/>`
		}
		data += `<application/></manifest>`
		path := fmt.Sprintf("stage%d!/AndroidManifest.xml", i)
		ctx := createDetectorCtx(path, []byte(data), types.FileTypeXML)
		file := types.NewFileAnalysis(path, types.FileTypeXML, int64(len(data)))
		engine.Detect(ctx, file)
		if len(file.Matches) != 0 {
			t.Fatalf("permissions from separate apps formed a declaration profile: %+v", file.Matches)
		}
	}
	if len(engine.GetFoundPermissions()) != 3 {
		t.Fatal("scan-wide declaration inventory lost")
	}
}

func TestCompleteNestedManifestKeepsItsOwnPermissionWitnesses(t *testing.T) {
	engine := NewPermissionRiskEngine()
	for _, path := range []string{"AndroidManifest.xml", "stage.apk!/AndroidManifest.xml"} {
		data := permissionLineManifest()
		ctx := createDetectorCtx(path, data, types.FileTypeXML)
		file := types.NewFileAnalysis(path, types.FileTypeXML, int64(len(data)))
		engine.Detect(ctx, file)
		if len(file.Matches) != 1 {
			t.Fatalf("independent complete declaration profile was lost: %s: %+v", path, file.Matches)
		}
		for _, evidence := range file.Matches[0].Evidence {
			if evidence.Location.File != path {
				t.Fatalf("another manifest supplied a permission witness: %s: %+v", path, evidence)
			}
		}
	}
}
