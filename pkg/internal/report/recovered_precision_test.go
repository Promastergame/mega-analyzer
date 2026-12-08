package report

import (
	"strings"
	"testing"
	"unicode/utf8"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func TestRecoveredLooseDEXStageAttribution(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	h1, h2, nested := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	p1, p2 := "recovered_code/"+h1+".dex#code/First.smali", "recovered_code/"+h2+".dex#code/Second.smali"
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "dex", SHA256: h1, Metadata: map[string]string{"source_path": "assets/encrypted (AES-decrypted)#offset=0xc"}},
		{Kind: "dex", SHA256: h2, Metadata: map[string]string{"source_path": "assets/encrypted (AES-decrypted)#offset=0x100"}},
		{Kind: "apk", SHA256: nested, Metadata: map[string]string{"source_path": "assets/other.apk"}},
	}}
	r.Files[p1] = &types.FileAnalysis{Hash: h1}
	r.Files[p2] = &types.FileAnalysis{Hash: h2}
	v := buildStaticIntelligence(r, []NetworkIndicatorView{
		{Value: "controller.example.org", Kind: "domain", File: p1 + ":42"},
		{Value: "10.111.222.1", Kind: "ip_address", Role: "Local address reference", File: p2 + ":5"},
	})
	if len(v.Stages) != 3 {
		t.Fatalf("expected outer, APK and grouped DEX stages: %+v", v.Stages)
	}
	stage := ""
	for _, ioc := range v.IOCs {
		if ioc.Value == h1 || ioc.Value == h2 || ioc.Value == "controller.example.org" {
			if ioc.Stage == "" || ioc.Stage == "outer" {
				t.Fatalf("lost recovered attribution: %+v", ioc)
			}
			if stage == "" {
				stage = ioc.Stage
			} else if stage != ioc.Stage {
				t.Fatalf("split sibling DEX stages: %+v", v)
			}
		}
	}
	if len(v.References) != 1 || v.References[0].Stage != stage {
		t.Fatalf("context attribution: %+v", v.References)
	}
	if got := reportSourcePath(`C:\scan\Code.smali:42`); got != `C:\scan\Code.smali` {
		t.Fatal(got)
	}
}

func TestRecoveredNetworkContextDoesNotBecomeC2ThroughEnrichment(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	sha := strings.Repeat("a", 64)
	p := "recovered_code/" + sha + ".dex#code/Client.smali"
	urls := []string{"https://issuetracker.google.com/issues/new?component=413107", "https://www.bing.com/", "https://google.com/", "https://api.ipify.org/", "https://checkip.amazonaws.com/", "https://ifconfig.me/ip", "https://icanhazip.com/"}
	f := &types.FileAnalysis{Path: p, Hash: sha, IsAppCode: true}
	for _, value := range urls {
		f.NetworkReferences = append(f.NetworkReferences, types.NetworkReference{URL: value})
	}
	for _, value := range []string{"10.111.222.1", "8.8.8.8", "2001:4860:4860::8888"} {
		f.NetworkReferences = append(f.NetworkReferences, types.NetworkReference{URL: value})
	}
	for _, value := range []string{"auth-agent@openssh.com", "keepalive@jcraft.com", "analyst@openssh.com"} {
		f.Matches = append(f.Matches, types.Match{Categorized: types.Categorized{Category: types.CategoryEmailAddress}, Pattern: value})
	}
	r.Files[p] = f
	for _, value := range urls {
		r.Findings = append(r.Findings, finding.Finding{RuleID: "recovered.stage_endpoints", Evidence: []finding.Evidence{{Type: "recovered_endpoint", Snippet: value, Location: finding.Location{File: p}}}})
	}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	for _, item := range items {
		if !item.Recovered {
			t.Fatalf("recovered literal marked outer: %+v", item)
		}
		if item.Kind == "email" {
			if item.Value != "analyst@openssh.com" {
				t.Fatalf("SSH extension became email: %+v", item)
			}
			continue
		}
		if !isNonTransportReferenceRole(item.Role) {
			t.Fatalf("reference promoted to C2: %+v", item)
		}
		if item.Value == "api.ipify.org" && item.Role != networkrefs.ExternalIPLookupRole {
			t.Fatalf("external-IP lookup mislabeled: %+v", item)
		}
	}
	v := buildStaticIntelligence(r, items)
	if len(v.IOCs) != 0 || len(v.References) != 10 {
		t.Fatalf("reference-only IOC leakage: %+v", v)
	}
	// A custom endpoint must survive alongside a homepage on the same host.
	f.NetworkReferences = append(f.NetworkReferences, types.NetworkReference{URL: "https://google.com/upload?token=secret"})
	for _, item := range NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators() {
		if item.Value == "google.com" && isNonTransportReferenceRole(item.Role) {
			t.Fatalf("independent endpoint hidden: %+v", item)
		}
	}
}

func TestExplanationPreviewKeepsUnicodeAndSparseMalformedText(t *testing.T) {
	source := "const/16 v3, 12\ninvoke-virtual {v0}, Ljava/net/HttpURLConnection;->getResponseCode()I\nconst-string v0, \"تم اكتشاف محاكي Ж\""
	for _, text := range []string{source, source + "\xd8...", source + "\x00"} {
		got := explanationPreview(text)
		if !utf8.ValidString(got) || strings.Contains(got, "Binary evidence") || !strings.Contains(got, "const/16 v3, 12") || strings.ContainsRune(got, 0) {
			t.Fatalf("text rendered as binary: %q", got)
		}
	}
}

func TestNetworkContextCannotHideIndependentRequestInEitherOrder(t *testing.T) {
	for _, host := range []string{"api.ipify.org", "issuetracker.google.com", "8.8.8.8", "google.com", "10.0.2.20"} {
		for _, reverse := range []bool{false, true} {
			r := types.NewAnalysisResult("sample.apk")
			contextURL := "https://" + host + "/"
			if host == "issuetracker.google.com" {
				contextURL += "issues/new?component=413107"
			}
			context := types.NetworkReference{URL: contextURL, Role: networkrefs.ReferenceOnlyNetworkRole(contextURL)}
			endpoint := types.NetworkReference{URL: "https://" + host + "/upload?otp=secret"}
			refs := []types.NetworkReference{context, endpoint}
			if reverse {
				refs[0], refs[1] = refs[1], refs[0]
			}
			r.Files["Client.smali"] = &types.FileAnalysis{Path: "Client.smali", IsAppCode: true, NetworkReferences: refs}
			items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
			if len(items) != 1 || isNonTransportReferenceRole(items[0].Role) {
				t.Fatalf("%s reverse=%v hid endpoint: %+v", host, reverse, items)
			}
		}
	}
}

func TestNestedRecoveredAPKPrefersMostSpecificSourceStage(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	parent, child := strings.Repeat("d", 64), strings.Repeat("e", 64)
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "apk", Depth: 1, SHA256: parent, Metadata: map[string]string{"source_path": "assets/parent"}},
		{Kind: "apk", Depth: 2, SHA256: child, Metadata: map[string]string{"source_path": "assets/parent!/assets/child", "parent_sha256": parent}},
	}}
	v := buildStaticIntelligence(r, []NetworkIndicatorView{
		{Value: "controller.example.org", Kind: "domain", File: "assets/parent!/assets/child!/AndroidManifest.xml:4"},
		{Value: "nested.example.org", Kind: "domain", File: "recovered_code/" + parent + ".apk!/recovered_code/" + child + ".apk#code/Client.smali:7"},
	})
	for _, ioc := range v.IOCs {
		if ioc.Type == "domain" && ioc.Stage != "stage-3" {
			t.Fatalf("nested APK attributed to parent: %+v", ioc)
		}
	}
}

func TestRecoveredStageSourcesNormalizeAndParentCyclesDoNotPropagate(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	a, b, dex := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("d", 64)
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "apk", SHA256: a, Metadata: map[string]string{"source_path": "assets/a", "parent_sha256": b}},
		{Kind: "apk", SHA256: b, Metadata: map[string]string{"source_path": "assets/b", "parent_sha256": a}},
		{Kind: "dex", SHA256: dex, Metadata: map[string]string{"source_path": `C:\scan\payload (AES-decrypted)#offset=0xc`}},
	}}
	v := buildStaticIntelligence(r, []NetworkIndicatorView{{Value: "controller.example.org", Kind: "domain", File: "C:/scan/payload (AES-decrypted)#code/Client.smali:4"}})
	for _, stage := range v.Stages {
		if stage.Parent == stage.ID || stage.ID == "stage-2" && stage.Parent == "stage-3" || stage.ID == "stage-3" && stage.Parent == "stage-2" {
			t.Fatalf("cyclic stage lineage: %+v", v.Stages)
		}
	}
	for _, ioc := range v.IOCs {
		if ioc.Type == "domain" && (ioc.Stage == "outer" || ioc.Stage == "") {
			t.Fatalf("raw normalized source ownership lost: %+v", ioc)
		}
	}
}
