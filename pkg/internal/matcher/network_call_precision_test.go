package matcher

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/types"
)

func TestNetworkCallRequiresInvocationRatherThanTypeDeclaration(t *testing.T) {
	for _, tc := range []struct {
		name, owner, method string
	}{
		{"http", "Ljava/net/HttpURLConnection;", "getInputStream()Ljava/io/InputStream;"},
		{"okhttp", "Lokhttp3/OkHttpClient;", "newCall(Lokhttp3/Request;)Lokhttp3/Call;"},
		{"retrofit", "Lretrofit2/Retrofit;", "create(Ljava/lang/Class;)Ljava/lang/Object;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			declarations := ".class public Lfixture/Download;\n.super " + tc.owner + "\n.field private connection:" + tc.owner + "\n"
			for _, called := range []bool{false, true} {
				matcher, err := NewMatcher(config.DefaultConfig())
				if err != nil {
					t.Fatal(err)
				}
				content := declarations
				if called {
					content += "    invoke-virtual {v0}, " + tc.owner + "->" + tc.method + "\n"
				}
				count := 0
				for _, match := range matcher.MatchContent(content, "smali/fixture/Download.smali") {
					if match.Category == types.CategoryNetworkCall {
						count++
						if !strings.HasPrefix(strings.TrimSpace(match.Text), "invoke-") || match.Line != 4 {
							t.Fatalf("declaration consumed a network call match: %+v", match)
						}
					}
				}
				want := 0
				if called {
					want = 1
				}
				if count != want {
					t.Fatalf("called=%v: network call matches=%d, want %d", called, count, want)
				}
			}
		})
	}
}
