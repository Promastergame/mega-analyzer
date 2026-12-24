package pipeline

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestTLSHostnameVerifierInstallationRequiresArgumentFlow(t *testing.T) {
	const construct = `new-instance v0, Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;
invoke-direct {v0}, Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;-><init>()V
`
	const global = `invoke-static {v0}, Ljavax/net/ssl/HttpsURLConnection;->setDefaultHostnameVerifier(Ljavax/net/ssl/HostnameVerifier;)V`
	cases := []struct {
		name, body, rule string
	}{
		{"global constructor", construct + global, "network.tls.global_allow_all_hostname_verifier"},
		{"global field", `sget-object v0, Lorg/apache/http/conn/ssl/SSLSocketFactory;->ALLOW_ALL_HOSTNAME_VERIFIER:Lorg/apache/http/conn/ssl/X509HostnameVerifier;
` + global, "network.tls.global_allow_all_hostname_verifier"},
		{"aliased argument", construct + `move-object/from16 v3, v0
invoke-static/range {v3 .. v3}, Ljavax/net/ssl/HttpsURLConnection;->setDefaultHostnameVerifier(Ljavax/net/ssl/HostnameVerifier;)V`, "network.tls.global_allow_all_hostname_verifier"},
		{"connection instance", construct + `invoke-virtual {v1, v0}, Ljavax/net/ssl/HttpsURLConnection;->setHostnameVerifier(Ljavax/net/ssl/HostnameVerifier;)V`, "network.tls.allow_all_hostname_verifier"},
		{"apache instance", construct + `invoke-virtual {v1, v0}, Lorg/apache/http/conn/ssl/SSLSocketFactory;->setHostnameVerifier(Lorg/apache/http/conn/ssl/X509HostnameVerifier;)V`, "network.tls.allow_all_hostname_verifier"},
		{"okhttp builder", construct + `invoke-virtual {v1, v0}, Lokhttp3/OkHttpClient$Builder;->hostnameVerifier(Ljavax/net/ssl/HostnameVerifier;)Lokhttp3/OkHttpClient$Builder;`, "network.tls.allow_all_hostname_verifier"},
		{"reference only", `const-string v0, "org.apache.http.conn.ssl.AllowAllHostnameVerifier"`, ""},
		{"unused constructor", construct, ""},
		{"unused field", `sget-object v0, Lorg/apache/http/conn/ssl/SSLSocketFactory;->ALLOW_ALL_HOSTNAME_VERIFIER:Lorg/apache/http/conn/ssl/X509HostnameVerifier;`, ""},
		{"wrong setter argument", construct + strings.Replace(global, "{v0}", "{v2}", 1), ""},
		{"overwritten argument", construct + "const/4 v0, 0x0\n" + global, ""},
		{"shared label fallthrough", construct + ":join\n" + global, "network.tls.global_allow_all_hostname_verifier"},
		{"jump prevents fallthrough donation", construct + "goto :elsewhere\n:other_branch\n" + global + "\n:elsewhere", ""},
		{"uninitialized object", strings.SplitN(construct, "\n", 2)[0] + "\n" + global, ""},
		{"method boundary", construct + ".end method\n.method static other()V\n" + global, ""},
		{"unrelated class name", strings.ReplaceAll(construct, "Lorg/apache/http/conn/ssl/", "Lcom/example/") + global, ""},
		{"commented call", construct + "# " + global, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			content := ".class public Lcom/app/Client;\n.super Ljava/lang/Object;\n.method static setup()V\n.locals 5\n" + tc.body + "\nreturn-void\n.end method\n"
			ctx, file := qualityContext("smali/com/app/Client.smali", content, types.FileTypeSmali)
			NewVulnNetworkDetector().Detect(ctx, file)
			var tls []types.Match
			for _, m := range file.Matches {
				if m.Category == types.CategoryInsecureTLS {
					tls = append(tls, m)
				}
			}
			if tc.rule == "" {
				if len(tls) != 0 {
					t.Fatalf("unproven installation became vulnerability: %+v", tls)
				}
				return
			}
			if len(tls) != 1 || tls[0].Metadata["rule_id"] != tc.rule || tls[0].Severity != types.SeverityHigh || !tls[0].IsCritical {
				t.Fatalf("missing high installation finding: %+v", tls)
			}
			lines := strings.Split(content, "\n")
			if tls[0].Line <= 0 || !strings.Contains(strings.ToLower(lines[tls[0].Line-1]), "hostnameverifier") || !strings.Contains(lines[tls[0].Line-1], "invoke-") {
				t.Fatalf("installation provenance points to wrong line: %+v", tls[0])
			}
			typed := typedFindingFromMatch(tls[0], "")
			if typed.Kind != finding.KindVulnerability || len(typed.CWE) != 1 || typed.CWE[0] != "CWE-295" {
				t.Fatalf("TLS vulnerability lost type/CWE: %+v", typed)
			}
		})
	}
}

func TestTLSHostnameVerifierSourceInstallation(t *testing.T) {
	for _, tc := range []struct {
		content string
		want    bool
	}{
		{`HttpsURLConnection.setDefaultHostnameVerifier(new AllowAllHostnameVerifier());`, true},
		{`client.setHostnameVerifier(SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);`, true},
		{`builder.hostnameVerifier(new org.apache.http.conn.ssl.AllowAllHostnameVerifier());`, true},
		{`AllowAllHostnameVerifier unused = new AllowAllHostnameVerifier();`, false},
		{`// client.setHostnameVerifier(SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);`, false},
		{`String docs = "client.setHostnameVerifier(SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);";`, false},
		{`String url = "http://example.org"; client.setHostnameVerifier(SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);`, true},
	} {
		ctx, file := qualityContext("Client.java", tc.content, types.FileTypeText)
		NewVulnNetworkDetector().Detect(ctx, file)
		if got := hasMatchCategory(file.Matches, types.CategoryInsecureTLS); got != tc.want {
			t.Errorf("insecure TLS=%v want=%v for %s: %+v", got, tc.want, tc.content, file.Matches)
		}
	}
}

func TestTLSHostnameInstallationPreservesOriginalOffsets(t *testing.T) {
	content := ".class public Lcom/app/Client;\r\n.source \"" + strings.Repeat("İ", 300) + "\"\r\n" +
		".method static setup()V\r\n.locals 2\r\n" +
		"const-string v1, \"" + strings.Repeat("İ", 300) + "\"\r\n" +
		"new-instance v0, Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;\r\n" +
		"invoke-direct {v0}, Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;-><init>()V\r\n" +
		"invoke-static {v0}, Ljavax/net/ssl/HttpsURLConnection;->setDefaultHostnameVerifier(Ljavax/net/ssl/HostnameVerifier;)V\r\nreturn-void\r\n.end method\r\n"
	ctx, _ := qualityContext("Client.smali", content, types.FileTypeSmali)
	issues := detectTLSSemantics(ctx.Content, ctx.ContentLower, ctx.FileType)
	if len(issues) != 1 || lineAt(ctx.LineOffsets, issues[0].offset) != 8 {
		t.Fatalf("CRLF/Unicode changed source location of installation: %+v", issues)
	}
}

func TestTLSUnrelatedVerifyMethodIsNotHostnameVerifier(t *testing.T) {
	content := `.class public Lcom/app/Feature;
.field verifier:Ljavax/net/ssl/HostnameVerifier;
.method public verify(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z
.locals 1
const/4 v0, 0x1
return v0
.end method`
	ctx, file := qualityContext("smali/com/app/Feature.smali", content, types.FileTypeSmali)
	NewVulnNetworkDetector().Detect(ctx, file)
	if hasMatchCategory(file.Matches, types.CategoryInsecureTLS) {
		t.Fatalf("a referenced verifier conferred its interface on unrelated verify method: %+v", file.Matches)
	}
}

func TestTLSHostnameVerifierConstantReturnProof(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{"const/4 v0, 0x1\nreturn v0", true},
		{"const/4 v0, 0x1 # true\nmove/from16 v1, v0\nnop\nreturn v1 # result", true},
		{"const/4 v0, 0x0\nreturn v0", false},
		{"const/4 v0, 0x1\nmove v0, p1\nreturn v0", false},
		{"const/4 v0, 0x1\nif-eqz p1, :fail\nreturn v0\n:fail\nconst/4 v0, 0x0\nreturn v0", false},
	} {
		content := ".class public Lcom/app/Verifier;\n.implements Ljavax/net/ssl/HostnameVerifier;\n.method public verify(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z\n.locals 2\n" + tc.body + "\n.end method"
		ctx, file := qualityContext("smali/com/app/Verifier.smali", content, types.FileTypeSmali)
		NewVulnNetworkDetector().Detect(ctx, file)
		if got := hasMatchCategory(file.Matches, types.CategoryInsecureTLS); got != tc.want {
			t.Errorf("constant-true proof=%v want=%v for %s: %+v", got, tc.want, tc.body, file.Matches)
		}
	}
}

func TestLocalAdplayerGlobalHostnameVerifier(t *testing.T) {
	const sample = "../../../viruses/9fd5973d8c7d65f6bc65297138ce08905f4c2613319df48ccfca7c7c6d106a40.apk"
	if _, err := os.Stat(sample); os.IsNotExist(err) {
		t.Skip("local adplayer APK fixture unavailable")
	} else if err != nil {
		t.Fatal(err)
	}
	z, err := zip.OpenReader(sample)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	for _, entry := range z.File {
		if !strings.HasSuffix(entry.Name, ".dex") {
			continue
		}
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		parser, err := apkloader.ParseDEXLazy(context.Background(), data)
		if err != nil {
			t.Fatal(err)
		}
		for _, class := range parser.GetClasses() {
			if class.ClassName != "Lcom/tcl/uniplayer/tuniplayer/TUniBasePlayer;" {
				continue
			}
			content := string(apkloader.GenerateSmaliClass(class, parser))
			ctx, file := qualityContext("smali/com/tcl/uniplayer/tuniplayer/TUniBasePlayer.smali", content, types.FileTypeSmali)
			NewVulnNetworkDetector().Detect(ctx, file)
			parser.Close()
			for _, m := range file.Matches {
				if m.Metadata["rule_id"] == "network.tls.global_allow_all_hostname_verifier" && m.Severity == types.SeverityHigh &&
					strings.Contains(m.Pattern, "AllowAllHostnameVerifier") && strings.Contains(m.Pattern, "setdefaulthostnameverifier") {
					t.Logf("%s line %d: %s", file.Path, m.Line, m.Pattern)
					return
				}
			}
			lines := strings.Split(content, "\n")
			for index, line := range lines {
				if strings.Contains(strings.ToLower(line), "hostnameverifier") {
					t.Log(strings.Join(lines[max(0, index-4):min(len(lines), index+5)], "\n"))
				}
			}
			t.Fatalf("real TUniBasePlayer global hostname bypass missed: %+v", file.Matches)
		}
		parser.Close()
	}
	t.Fatal("TUniBasePlayer class absent from APK")
}
