package main

import (
	"reflect"
	"testing"

	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

func TestReleaseMethodBodiesPreservesFixedWebViewLureRole(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	const path = "smali/com/example/ChallanWebActivity.smali"
	const page = "https://echallan.parivahan.gov.in/index/accused-challan"
	r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true, SmaliClass: &types.SmaliClass{Name: "com.example.ChallanWebActivity", Methods: []types.SmaliMethod{{
		Name: "onCreate", Body: []string{`const-string v7, "` + page + `"`, `invoke-virtual {v3, v7}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V`},
		StringConsts: []types.StringConstant{{SourceLocation: types.SourceLocation{Line: 243}, Register: "v7", Value: page}},
	}}}}
	r.Files["strings.xml"] = &types.FileAnalysis{Path: "strings.xml", NetworkReferences: []types.NetworkReference{{URL: "https://ghostx-panel-default-rtdb.firebaseio.com"}}}
	before := report.NewViewBuilder(r, report.DefaultOptions()).Build()
	if len(before.Intelligence.References) != 1 || before.Intelligence.References[0].Role != "Decoy / Lure Target" || len(before.Intelligence.IOCs) != 1 {
		t.Fatalf("fixture lacks lure/endpoint distinction: %+v", before.Intelligence)
	}
	releaseMethodBodies(r, nil)
	if r.Files[path].SmaliClass.Methods[0].Body != nil {
		t.Fatal("body retained to preserve URL role")
	}
	after := report.NewViewBuilder(r, report.DefaultOptions()).Build()
	if !reflect.DeepEqual(before.Intelligence, after.Intelligence) || !reflect.DeepEqual(before.NetworkIndicators, after.NetworkIndicators) {
		t.Fatalf("compaction changed IOC semantics: before=%+v after=%+v", before.Intelligence, after.Intelligence)
	}
	releaseMethodBodies(r, nil)
	if len(r.Files[path].NetworkReferences) != 1 {
		t.Fatal("repeated release duplicated URL context")
	}
}
