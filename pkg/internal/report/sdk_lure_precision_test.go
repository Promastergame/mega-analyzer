package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func TestSDKDocumentationAndFixedGovernmentWebViewStayOutOfOperationalIOC(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	for _, tc := range []struct{ path, value string }{
		{"smali/com/google/firebase/firestore/DocumentReference.smali", "https://bit.ly/2XFpdma"},
		{"smali/androidx/work/impl/utils/ForceStopRunnable.smali", "https://developer.android.com/training/articles/direct-boot"},
		{"smali/androidx/room/RoomDatabase.smali", "https://issuetracker.google.com/issues/new?component=413107&template=1096568"},
		{"smali/kotlin/jvm/internal/Intrinsics.smali", "https://youtrack.jetbrains.com/issue/KT-55980"},
	} {
		r.Files[tc.path] = &types.FileAnalysis{Path: tc.path, NetworkReferences: []types.NetworkReference{{URL: tc.value}}, Matches: []types.Match{{
			Categorized: types.Categorized{Category: types.CategoryNetworkEndpoint}, Pattern: tc.value,
			Metadata: map[string]string{"host": strings.Split(strings.TrimPrefix(tc.value, "https://"), "/")[0]},
		}}}
	}
	const lure = "https://echallan.parivahan.gov.in/index/accused-challan"
	r.Files["smali/app/ChallanWebActivity.smali"] = &types.FileAnalysis{Path: "smali/app/ChallanWebActivity.smali", IsAppCode: true,
		SmaliClass: &types.SmaliClass{Name: "app.ChallanWebActivity", Methods: []types.SmaliMethod{{Name: "onCreate", Body: []string{
			`const-string v7, "` + lure + `"`,
			`invoke-virtual {v3, v7}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V`,
		}, StringConsts: []types.StringConstant{{Register: "v7", Value: lure}}}}}}
	r.Files["smali/app/DomainRegistry.smali"] = &types.FileAnalysis{Path: "smali/app/DomainRegistry.smali", IsAppCode: true,
		NetworkReferences: []types.NetworkReference{{URL: "https://nexus-panel.in/api/"}, {URL: "https://ghostx-panel-default-rtdb.firebaseio.com/"}}}

	check := func() {
		t.Helper()
		hosts := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
		if len(hosts) != 6 {
			t.Fatalf("SDK documentation references or tenant lost: %+v", hosts)
		}
		v := buildStaticIntelligence(r, hosts)
		if len(v.IOCs) != 2 || !hasIOC(v.IOCs, "domain", "nexus-panel.in") || !hasIOC(v.IOCs, "domain", "ghostx-panel-default-rtdb.firebaseio.com") || len(v.References) != 4 || !hasIOC(v.References, "domain", "echallan.parivahan.gov.in") {
			t.Fatalf("fixed government WebView was confused with a controller: %+v", v)
		}
	}
	check()
	networkrefs.PreserveHostRoles(r)
	for _, file := range r.Files {
		if file.SmaliClass != nil {
			for i := range file.SmaliClass.Methods {
				file.SmaliClass.Methods[i].Body = nil
				file.SmaliClass.Methods[i].Instructions = nil
			}
		}
	}
	check()
}

func TestPreservedReferenceRolesKeepIndependentTransportOnSameHost(t *testing.T) {
	for _, host := range []string{"echallan.parivahan.gov.in", "play.google.com"} {
		r := types.NewAnalysisResult("fixture.apk")
		const path = "smali/app/Client.smali"
		page, endpoint := "https://"+host+"/page", "https://"+host+"/api/upload"
		r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true, SmaliClass: &types.SmaliClass{Name: "app.Client", Methods: []types.SmaliMethod{
			{Name: "web", Body: []string{`const-string v0, "` + page + `"`, `invoke-virtual {v1, v0}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V`}, StringConsts: []types.StringConstant{{Value: page}}},
			{Name: "post", Body: []string{`const-string v0, "` + endpoint + `"`, `const-string v2, "X-Signature"`, `invoke-virtual {v1, v0}, Lokhttp3/Request$Builder;->url(Ljava/lang/String;)Lokhttp3/Request$Builder;`}, StringConsts: []types.StringConstant{{Value: endpoint}}},
		}}}
		before := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
		networkrefs.PreserveHostRoles(r)
		for i := range r.Files[path].SmaliClass.Methods {
			r.Files[path].SmaliClass.Methods[i].Body = nil
		}
		after := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
		if len(after) != 1 || !hasIOC(buildStaticIntelligence(r, after).IOCs, "domain", host) || after[0].Role != before[0].Role || !strings.Contains(after[0].Role, "C2 / Exfil candidate") {
			t.Fatalf("reference role hid independently witnessed transport: before=%+v after=%+v", before, after)
		}
	}
}
