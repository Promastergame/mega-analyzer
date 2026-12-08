package report

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/types"
)

func TestAPKSigningSeparatesIntegrityAndPublisher(t *testing.T) {
	var out strings.Builder
	r := types.NewAnalysisResult("sample.apk")
	russianReporter(r).buildAPKSigning(&out, &types.APKSigningInfo{Certificates: []types.APKCertificate{{Subject: "CN=Unverified author", Verified: true, SelfSigned: true, Schemes: []string{"v2"}}}})
	for _, want := range []string{"Целостность подписи", "Действительна", "Издатель", "Самоподписанный / Издатель не проверен", "v2"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %s", want, out.String())
		}
	}
	if got := apkPublisherEvidence(Language("en"), types.APKCertificate{Verified: true}); got != "Unverified" {
		t.Fatalf("valid signature authenticated publisher: %s", got)
	}
	out.Reset()
	md := NewMarkdownRenderer(MarkdownOptions{Language: Language("en")})
	md.sb = markdownWriter{Writer: &out}
	md.renderAPKSigning(&types.APKSigningInfo{Certificates: []types.APKCertificate{{Verified: true, SelfSigned: true, Schemes: []string{"v2"}}}})
	for _, want := range []string{"Signature integrity: v2: Valid", "Publisher: Self-signed / Unverified"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in markdown: %s", want, out.String())
		}
	}
}

func TestAPKSigningGroupsCertificateAndPreservesSchemeIntegrity(t *testing.T) {
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	info := &types.APKSigningInfo{Certificates: []types.APKCertificate{
		{Subject: "CN=Shared AOSP", SHA256: digest, SHA1: "shared", Schemes: []string{"v1"}, SelfSigned: true},
		{Subject: "CN=Shared AOSP", SHA256: strings.ToUpper(digest), SHA1: "shared", Schemes: []string{"v2", "v3"}, Verified: true, SelfSigned: true},
		{Subject: "CN=Different key", SHA256: strings.Repeat("b", 64), Schemes: []string{"v2"}, Verified: true},
		{Subject: "CN=Unknown fingerprint", Schemes: []string{"v1"}},
		{Subject: "CN=Unknown fingerprint", Schemes: []string{"v2"}, Verified: true},
	}}
	before, _ := json.Marshal(info)
	groups := groupAPKSigningCertificates(info.Certificates)
	if len(groups) != 4 {
		t.Fatalf("merged distinct/unidentified keys or kept duplicate certificate: %+v", groups)
	}
	if got := strings.Join(groups[0].certificate.Schemes, ","); got != "v1,v2,v3" {
		t.Fatalf("lost schemes: %s", got)
	}
	integrity := apkGroupedIntegrity(Language("en"), groups[0])
	for _, want := range []string{"v1: Unverified (certificate extracted)", "v2: Valid", "v3: Valid"} {
		if !strings.Contains(integrity, want) {
			t.Fatalf("scheme status flattened: %s", integrity)
		}
	}
	var html strings.Builder
	r := russianReporter(types.NewAnalysisResult("sample.apk"))
	r.mdOpts.Language = Language("en")
	r.buildAPKSigning(&html, info)
	if strings.Count(html.String(), "CN=Shared AOSP") != 1 || !strings.Contains(html.String(), integrity) || !strings.Contains(html.String(), "Self-signed / Unverified") {
		t.Fatalf("HTML lost grouped signer semantics: %s", html.String())
	}
	var markdown strings.Builder
	md := NewMarkdownRenderer(MarkdownOptions{Language: Language("en")})
	md.sb = markdownWriter{Writer: &markdown}
	md.renderAPKSigning(info)
	if strings.Count(markdown.String(), "CN=Shared AOSP") != 1 || !strings.Contains(markdown.String(), integrity) {
		t.Fatalf("Markdown lost grouped signer semantics: %s", markdown.String())
	}
	after, _ := json.Marshal(info)
	if string(before) != string(after) {
		t.Fatal("display grouping mutated canonical certificate records")
	}
}

func TestAPKSigningPrivateCineCertificateGrouping(t *testing.T) {
	path := os.Getenv("MEGA_SIGNING_APK")
	if path == "" {
		t.Skip("set MEGA_SIGNING_APK for optional private signing regression")
	}
	info := apkloader.InspectAPKSigning(path)
	if info == nil || len(info.Certificates) < 2 {
		t.Fatal("expected separately extracted and verified signer records")
	}
	groups := groupAPKSigningCertificates(info.Certificates)
	if len(groups) != 1 {
		t.Fatalf("expected one shared signer, raw records=%d groups=%d", len(info.Certificates), len(groups))
	}
	integrity := apkGroupedIntegrity(Language("en"), groups[0])
	for _, want := range []string{"v1: Unverified (certificate extracted)", "v2: Valid", "v3: Valid"} {
		if !strings.Contains(integrity, want) {
			t.Fatalf("missing %q: %s", want, integrity)
		}
	}
	t.Logf("one signer: %s; %s; publisher=%s", groups[0].certificate.SHA256, integrity, apkPublisherEvidence(Language("en"), groups[0].certificate))
}
