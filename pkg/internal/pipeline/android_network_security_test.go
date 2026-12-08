package pipeline

import (
	"archive/zip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/nsc"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

func networkPolicyFixture(t *testing.T, manifest string, files map[string][]byte) (*Pipeline, string) {
	t.Helper()
	directory := t.TempDir()
	files["AndroidManifest.xml"] = []byte(manifest)
	for name, data := range files {
		file := filepath.Join(directory, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	p := &Pipeline{config: config.DefaultConfig(), stats: NewPipelineStats(), result: types.NewAnalysisResult("fixture.apk")}
	return p, directory
}

func TestNetworkPolicyResolvesObfuscatedPathsAndAliases(t *testing.T) {
	table := &axml.ResourceTable{Packages: []axml.ResourcePackage{{ID: 0x7f, Name: "app", Types: []axml.ResourceType{{ID: 1, Name: "xml", Entries: []axml.ResourceEntry{
		{ID: 0, Name: "network_security_config", Values: []axml.ConfigValue{{Value: "@0x7f010001"}}},
		{ID: 1, Name: "alias", Values: []axml.ConfigValue{{Value: "res/8G.xml"}, {Config: "v28", Value: "res/2Q.xml"}, {Value: "../escaped.xml"}}},
	}}}}}}
	for _, reference := range []string{"@xml/network_security_config", "@app:xml/network_security_config", "@0x7f010000"} {
		if got := networkPolicyResourcePaths(reference, table); !slices.Equal(got, []string{"res/8G.xml", "res/2Q.xml"}) {
			t.Fatalf("%s resolved to %v", reference, got)
		}
	}
	data, err := json.Marshal(table)
	if err != nil {
		t.Fatal(err)
	}
	p, directory := networkPolicyFixture(t, `<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:networkSecurityConfig="@xml/network_security_config"/></manifest>`, map[string][]byte{
		"resources.arsc.json": data,
		"res/8G.xml": []byte(`<network-security-config>
<base-config cleartextTrafficPermitted="false"><trust-anchors><certificates src="user"/></trust-anchors></base-config>
<domain-config cleartextTrafficPermitted="true"><domain includeSubdomains="true">api.policy-test.com</domain><domain>47.113.112.162</domain></domain-config>
</network-security-config>`),
		"res/2Q.xml":     []byte(`<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>`),
		"res/orphan.xml": []byte(`<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>`),
	})
	p.recoverNetworkSecurityConfigs(context.Background(), directory)
	file := p.result.Files["res/8G.xml"]
	if file == nil || len(file.NetworkReferences) != 2 || len(file.Matches) != 2 || file.NetworkReferences[0].Line != 3 {
		t.Fatalf("policy facts missing: %+v", file)
	}
	if p.result.Files["res/orphan.xml"] != nil {
		t.Fatal("unreferenced policy was treated as active")
	}
	for _, match := range file.Matches {
		f := typedFindingFromMatch(match, "")
		if match.Metadata["rule_id"] == "android.network_security.user_ca_trust" && (f.Severity != "high" || !slices.Contains(f.CWE, "CWE-295")) {
			t.Fatalf("user trust severity/taxonomy missing: %+v", f)
		}
	}
	p.recoverNetworkSecurityConfigs(context.Background(), directory)
	if len(file.Matches) != 2 || len(file.NetworkReferences) != 2 || p.result.Stats.TotalMatches != 2 {
		t.Fatal("repeated policy recovery duplicated findings or references")
	}
	view := report.NewViewBuilder(p.result, report.DefaultOptions()).Build()
	for _, host := range []string{"api.policy-test.com", "47.113.112.162"} {
		if !slices.ContainsFunc(view.Intelligence.IOCs, func(i report.IOC) bool { return i.Value == host }) {
			t.Errorf("policy host %s absent from IOC summary: %+v", host, view.Intelligence.IOCs)
		}
		if item := slices.IndexFunc(view.NetworkIndicators, func(i report.NetworkIndicatorView) bool { return i.Value == host }); item < 0 || view.NetworkIndicators[item].Recovered || view.NetworkIndicators[item].Role != "Network security policy domain" {
			t.Errorf("policy provenance incorrect: %+v", view.NetworkIndicators)
		}
	}
}

func TestNetworkPolicyInheritanceAndDebugScope(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		debug        bool
		ca, clear    bool
	}{
		{"system-only override", `<network-security-config><base-config><trust-anchors><certificates src="system"/></trust-anchors></base-config><domain-config cleartextTrafficPermitted="false"><domain>safe.policy-test.com</domain><domain-config><domain>child.safe.policy-test.com</domain></domain-config></domain-config></network-security-config>`, false, false, false},
		{"release debug anchors", `<network-security-config><debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides></network-security-config>`, false, false, false},
		{"debug anchors enabled", `<network-security-config><debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides></network-security-config>`, true, true, false},
		{"inherited user and cleartext", `<network-security-config><base-config cleartextTrafficPermitted="true"><trust-anchors><certificates src="user"/></trust-anchors></base-config><domain-config><domain>inherited.policy-test.com</domain><domain-config cleartextTrafficPermitted="false"><trust-anchors><certificates src="system"/></trust-anchors><domain>restricted.policy-test.com</domain></domain-config></domain-config></network-security-config>`, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := parseNetworkPolicy([]byte(tc.source))
			if doc == nil {
				t.Fatal("valid policy did not parse")
			}
			refs, matches := analyzeNetworkPolicy("res/xml/security.xml", doc, tc.debug, true)
			ca, clear := false, false
			for _, match := range matches {
				ca = ca || match.Metadata["rule_id"] == "android.network_security.user_ca_trust"
				clear = clear || match.Metadata["rule_id"] == "android.network_security.cleartext_permitted"
			}
			if ca != tc.ca || clear != tc.clear {
				t.Errorf("effective flags ca=%t cleartext=%t; matches=%+v", ca, clear, matches)
			}
			for _, ref := range refs {
				if strings.HasPrefix(ref.URL, "restricted.") && (!strings.Contains(ref.RoleEvidence[0], "user CA trust=false") || !strings.Contains(ref.RoleEvidence[0], "cleartextTrafficPermitted=false")) {
					t.Errorf("child override lost: %+v", ref)
				}
			}
		})
	}
}

func TestNetworkPolicyLocalScopeKeepsEvidenceWithoutInfrastructureReference(t *testing.T) {
	doc := parseNetworkPolicy([]byte(`<network-security-config><domain-config cleartextTrafficPermitted="true"><domain>localhost</domain><domain>api.example.com</domain><domain>invalid host</domain></domain-config></network-security-config>`))
	refs, matches := analyzeNetworkPolicy("res/xml/security.xml", doc, false, true)
	if len(refs) != 1 || refs[0].URL != "api.example.com" || len(matches) != 1 {
		t.Fatalf("local/invalid host entered infrastructure references: %+v %+v", refs, matches)
	}
	for _, scope := range []string{"domain localhost: ", "domain api.example.com: "} {
		if !slices.ContainsFunc(matches[0].Evidence, func(e finding.Evidence) bool { return strings.HasPrefix(e.Snippet, scope) }) {
			t.Errorf("native policy lost evidence for %s: %+v", scope, matches[0].Evidence)
		}
	}
	if slices.ContainsFunc(matches[0].Evidence, func(e finding.Evidence) bool { return strings.HasPrefix(e.Snippet, "domain invalid host: ") }) {
		t.Fatal("invalid host accepted as a policy scope")
	}
	if _, matches := analyzeNetworkPolicy("res/xml/orphan.xml", doc, false, false); len(matches) != 0 {
		t.Fatal("unreferenced local policy was treated as active")
	}
}

func TestNetworkPolicyNamespaceMutationsCannotChangePolicyMeaning(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		wantCA       bool
	}{
		{"qualified attribute cannot suppress user anchor", `<network-security-config xmlns:x="urn:other"><base-config><trust-anchors><certificates src="user" x:src="system"/></trust-anchors></base-config></network-security-config>`, true},
		{"qualified attribute cannot add user anchor", `<network-security-config xmlns:x="urn:other"><base-config><trust-anchors><certificates src="system" x:src="user"/></trust-anchors></base-config></network-security-config>`, false},
		{"qualified certificate is not an anchor", `<network-security-config xmlns:x="urn:other"><base-config><trust-anchors><x:certificates src="user"/></trust-anchors></base-config></network-security-config>`, false},
		{"qualified config is not a policy scope", `<network-security-config xmlns:x="urn:other"><x:base-config cleartextTrafficPermitted="true"><trust-anchors><certificates src="user"/></trust-anchors></x:base-config></network-security-config>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := parseNetworkPolicy([]byte(tc.source))
			if doc == nil {
				t.Fatal("valid namespace fixture rejected")
			}
			_, matches := analyzeNetworkPolicy("res/xml/security.xml", doc, false, true)
			gotCA := slices.ContainsFunc(matches, func(m types.Match) bool { return m.Metadata["rule_id"] == "android.network_security.user_ca_trust" })
			if gotCA != tc.wantCA {
				t.Fatalf("namespace mutation changed effective trust: %+v", matches)
			}
		})
	}
	if parseNetworkPolicy([]byte(`<x:network-security-config xmlns:x="urn:other"><base-config cleartextTrafficPermitted="true"/></x:network-security-config>`)) != nil {
		t.Fatal("namespaced policy root accepted")
	}
	for _, manifest := range []string{
		`<manifest><application networkSecurityConfig="@xml/orphan"/></manifest>`,
		`<manifest xmlns:x="urn:other"><application x:networkSecurityConfig="@xml/orphan"/></manifest>`,
	} {
		if ref, _ := networkPolicyManifest([]byte(manifest)); ref != "" {
			t.Fatalf("foreign/unqualified manifest attribute activated %s", ref)
		}
	}
}

func TestNetworkPolicyFindingsSurviveFullPipelineFPFilter(t *testing.T) {
	table := &axml.ResourceTable{Packages: []axml.ResourcePackage{{ID: 0x7f, Name: "app", Types: []axml.ResourceType{{ID: 1, Name: "xml", Entries: []axml.ResourceEntry{
		{ID: 0, Name: "network_security_config", Values: []axml.ConfigValue{{Config: "default", Value: "res/8G.xml"}}},
	}}}}}}
	encoded, err := json.Marshal(table)
	if err != nil {
		t.Fatal(err)
	}
	_, directory := networkPolicyFixture(t, `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app"><application android:networkSecurityConfig="@xml/network_security_config"/></manifest>`, map[string][]byte{
		"resources.arsc.json": encoded,
		"res/8G.xml":          []byte(`<network-security-config><base-config cleartextTrafficPermitted="true"><trust-anchors><certificates src="user"/></trust-anchors></base-config><domain-config><domain>res-litaos.coocaa.asia</domain></domain-config></network-security-config>`),
	})
	cfg := leanPipelineConfig(t)
	cfg.FPFilter.Enabled = true
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Run(context.Background(), directory)
	if err != nil {
		t.Fatal(err)
	}
	if result.FPFilterResults == nil {
		t.Fatal("full pipeline skipped the FP filter")
	}
	for rule, severity := range map[string]string{
		"android.network_security.user_ca_trust":       "high",
		"android.network_security.cleartext_permitted": "medium",
	} {
		if !slices.ContainsFunc(result.Findings, func(item finding.Finding) bool {
			return item.RuleID == rule && item.Kind == finding.KindVulnerability && item.Severity == severity && len(item.Evidence) > 0
		}) {
			t.Errorf("effective policy finding %s did not survive filtering and typed projection: %+v", rule, result.Findings)
		}
		if !slices.ContainsFunc(result.FPFilterResults.ClassifiedFindings, func(item types.ClassifiedFinding) bool {
			return item.Original != nil && item.Original.Metadata["rule_id"] == rule && item.FinalScore >= cfg.FPFilter.MinScore
		}) {
			t.Errorf("policy finding %s did not pass the real FP filter: %+v", rule, result.FPFilterResults)
		}
	}
	view := report.NewViewBuilder(result, report.DefaultOptions()).Build()
	if !slices.ContainsFunc(view.Intelligence.IOCs, func(item report.IOC) bool { return item.Value == "res-litaos.coocaa.asia" }) {
		t.Fatal("policy IOC was lost during normal pipeline filtering/reporting")
	}
}

func TestNetworkPolicyFallbackDoesNotAssertUnlinkedOrMalformedPolicy(t *testing.T) {
	p, directory := networkPolicyFixture(t, `<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:networkSecurityConfig="@xml/unknown"/></manifest>`, map[string][]byte{
		"res/8G.xml":           []byte(`<network-security-config><base-config cleartextTrafficPermitted="true"><trust-anchors><certificates src="user"/></trust-anchors></base-config><domain-config><domain>unresolved.policy-test.com</domain></domain-config></network-security-config>`),
		"res/malformed.xml":    []byte(`<network-security-config><base-config cleartextTrafficPermitted="true"/>`),
		"res/layout/decoy.xml": []byte(`<LinearLayout><network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config></LinearLayout>`),
	})
	p.recoverNetworkSecurityConfigs(context.Background(), directory)
	if file := p.result.Files["res/8G.xml"]; file == nil || len(file.Matches) != 0 || len(file.NetworkReferences) != 1 {
		t.Fatalf("fallback must retain inventory without asserting the unresolved policy is active: %+v", file)
	}
	if len(p.result.Files) != 1 {
		t.Fatalf("malformed/non-root config was accepted: %+v", p.result.Files)
	}
	p, directory = networkPolicyFixture(t, `<manifest><application/></manifest>`, map[string][]byte{"res/8G.xml": []byte(`<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>`)})
	p.recoverNetworkSecurityConfigs(context.Background(), directory)
	if len(p.result.Files) != 0 {
		t.Fatal("manifest without networkSecurityConfig adopted an orphan policy")
	}
}

func TestLocalAdplayerObfuscatedNetworkSecurityPolicy(t *testing.T) {
	const sample = "../../../viruses/9fd5973d8c7d65f6bc65297138ce08905f4c2613319df48ccfca7c7c6d106a40.apk"
	z, err := zip.OpenReader(sample)
	if os.IsNotExist(err) {
		t.Skip("local adplayer APK fixture unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	files := map[string][]byte{}
	for _, entry := range z.File {
		if !slices.Contains([]string{"AndroidManifest.xml", "resources.arsc", "res/8G.xml"}, entry.Name) {
			continue
		}
		f, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name], err = io.ReadAll(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(files) != 3 || !axml.IsBinaryXML(files["res/8G.xml"]) {
		t.Fatal("sample lacks expected binary resource fixtures")
	}
	p, directory := networkPolicyFixture(t, string(files["AndroidManifest.xml"]), files)
	p.recoverNetworkSecurityConfigs(context.Background(), directory)
	file := p.result.Files["res/8G.xml"]
	if file == nil || len(file.Matches) != 2 {
		t.Fatalf("actual binary network policy not resolved: %+v\n%s", file, networkPolicyText(files["res/8G.xml"]))
	}
	if slices.ContainsFunc(file.NetworkReferences, func(ref types.NetworkReference) bool { return ref.URL == "localhost" }) {
		t.Fatal("localhost policy scope became an infrastructure reference")
	}
	if !slices.ContainsFunc(file.Matches, func(match types.Match) bool {
		return match.Metadata["rule_id"] == "android.network_security.cleartext_permitted" && slices.ContainsFunc(match.Evidence, func(e finding.Evidence) bool {
			return strings.HasPrefix(e.Snippet, "domain localhost: ")
		})
	}) {
		t.Fatal("localhost setting is missing from the native policy evidence")
	}
	view := report.NewViewBuilder(p.result, report.DefaultOptions()).Build()
	for _, host := range []string{"47.113.112.162", "360mads.com", "euads-o.api.leiniao.com", "beta-res-hw-liteos.skysrt.com", "res-litaos.coocaa.asia", "gcdn.2mdn.net"} {
		if !slices.ContainsFunc(view.Intelligence.IOCs, func(item report.IOC) bool { return item.Value == host }) {
			t.Errorf("actual policy host %s missing from IOC summary: %+v", host, view.Intelligence.IOCs)
		}
	}
	sidecar, err := nsc.AuditDir(directory)
	if err != nil || sidecar == nil || !sidecar.Present || !strings.HasSuffix(filepath.ToSlash(sidecar.Source), "res/8G.xml") || !sidecar.BaseHasUserTrustAnchor || len(sidecar.DomainsCleartextPermitted) < 9 {
		t.Fatalf("standalone audit missed the actual binary selected resource: %v %+v", err, sidecar)
	}
	t.Logf("resolved res/8G.xml: %d domain/IP policy references, %d security findings", len(file.NetworkReferences), len(file.Matches))
}
