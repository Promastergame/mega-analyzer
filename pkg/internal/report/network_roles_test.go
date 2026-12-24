package report

import (
	"mega-analyzer/pkg/internal/types"
	"testing"
)

func TestNetworkRolesFollowHelperURLArguments(t *testing.T) {
	r := types.NewAnalysisResult("")
	r.Files = map[string]*types.FileAnalysis{"Repo.smali": {Hash: "dex-a", IsAppCode: true, SmaliClass: &types.SmaliClass{Name: "com.test.Repo", Methods: []types.SmaliMethod{
		{Name: "base", ReturnType: "Ljava/lang/String;", Body: []string{`const-string v0, "https://panel.example/api/"`, `return-object v0`}},
		{Name: "client", Body: []string{`invoke-static {}, Lcom/test/Repo;->base()Ljava/lang/String;`, `move-result-object v0`, `const-string v9, "https://unrelated.example/"`, `const-string v8, "X-Signature"`, `invoke-virtual {v1, v0}, Lretrofit2/Retrofit$Builder;->baseUrl(Ljava/lang/String;)Lretrofit2/Retrofit$Builder;`}},
		{Name: "lure", Body: []string{`const-string v0, "https://news.google.com/"`, `invoke-virtual {v1, v0}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V`}},
		{Name: "overwritten", Body: []string{`const-string v0, "https://discarded.example/"`, `const-string v0, "not a URL"`, `invoke-virtual {v1, v0}, Lokhttp3/Request$Builder;->url(Ljava/lang/String;)Lokhttp3/Request$Builder;`}},
	}}}}
	roles := buildHostRoleIndex(r)
	if roles["panel.example"].role != "C2 / Exfil candidate" || roles["news.google.com"].role != "Decoy / Lure Target" {
		t.Fatalf("missing contextual role: %+v", roles)
	}
	if roles["unrelated.example"].role != "" || roles["discarded.example"].role != "" {
		t.Fatalf("unrelated or overwritten constant became a network endpoint: %+v", roles)
	}
}
