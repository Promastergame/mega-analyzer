package networkrefs

import (
	"reflect"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestHostRolesMergePolicyAndRequestContextsAcrossCompaction(t *testing.T) {
	const host = "api.360mads.com"
	const endpoint = "https://" + host + "/api"
	const path = "smali/com/example/Client.smali"
	const wantRole = "Multiple contexts: Network security policy domain; Network endpoint; C2 / Exfil candidate"
	r := types.NewAnalysisResult("fixture.apk")
	r.Files["res/8G.xml"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{{
		URL: host, Source: "network-security-config/domain", Role: "Network security policy domain",
		RoleEvidence: []string{"res/8G.xml:1"},
	}}}
	method := func(name string, line int, body ...string) types.SmaliMethod {
		return types.SmaliMethod{
			Name: name, ReturnType: "V", SourceRange: types.SourceRange{LineStart: line},
			Body: append([]string{
				`const-string v1, "` + endpoint + `"`,
				`invoke-virtual {v0, v1}, Lokhttp3/Request$Builder;->url(Ljava/lang/String;)Lokhttp3/Request$Builder;`,
			}, body...),
			StringConsts: []types.StringConstant{{Value: endpoint, Register: "v1", SourceLocation: types.SourceLocation{Line: line}}},
		}
	}
	r.Files[path] = &types.FileAnalysis{IsAppCode: true, SmaliClass: &types.SmaliClass{
		Name: "com.example.Client", Methods: []types.SmaliMethod{
			method("endpoint", 10),
			method("send", 20, `invoke-virtual {v0, v2}, Lokhttp3/Request$Builder;->post(Lokhttp3/RequestBody;)Lokhttp3/Request$Builder;`),
		},
	}}
	before := BuildHostRoleIndex(r)[host]
	if before.Role != wantRole || len(before.Evidence) != 3 {
		t.Fatalf("lost or duplicated contexts: %+v", before)
	}
	for i := 0; i < 3; i++ {
		PreserveHostRoles(r)
		if got := BuildHostRoleIndex(r)[host]; !reflect.DeepEqual(got, before) {
			t.Fatalf("preserve pass %d changed host context: before=%+v after=%+v", i, before, got)
		}
	}
	if got := len(r.Files[path].NetworkReferences); got != 1 {
		t.Fatalf("preservation duplicated URL references: %d", got)
	}
	for i := range r.Files[path].SmaliClass.Methods {
		r.Files[path].SmaliClass.Methods[i].Body = nil
	}
	for i := 0; i < 3; i++ {
		PreserveHostRoles(r)
		if got := BuildHostRoleIndex(r)[host]; !reflect.DeepEqual(got, before) {
			t.Fatalf("compact pass %d changed host context: before=%+v after=%+v", i, before, got)
		}
	}
}

func TestHostRolesMergeExistingReferencesWithoutOverwritingEvidence(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.Files["a.xml"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{{
		URL: "https://api.example.com", Role: "Multiple contexts: Multiple contexts: Network security policy domain; Network endpoint",
		RoleEvidence: []string{"a.xml:1"},
	}}}
	r.Files["b.smali"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{{
		URL: "https://api.example.com", Role: "Multiple contexts: Network endpoint; C2 / Exfil candidate; Network endpoint",
		RoleEvidence: []string{"b.smali:10", "a.xml:1"},
	}}}
	got := BuildHostRoleIndex(r)["api.example.com"]
	want := HostRole{
		Role:     "Multiple contexts: Network security policy domain; Network endpoint; C2 / Exfil candidate",
		Evidence: []string{"a.xml:1", "b.smali:10"},
	}
	if !reflect.DeepEqual(got, want) || strings.Count(got.Role, "Multiple contexts:") != 1 {
		t.Fatalf("reference context merge: got=%+v want=%+v", got, want)
	}
}
