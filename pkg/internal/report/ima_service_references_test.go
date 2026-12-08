package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

var imaServiceHosts = []string{"admob-gmats.uc.r.appspot.com", "googleads.g.doubleclick.net", "imasdk.googleapis.com", "pagead2.googlesyndication.com", "www.google.com"}

func imaServiceReferenceFixture() *types.AnalysisResult {
	r := types.NewAnalysisResult("ima.apk")
	const path = "classes4.dex!/smali/com/google/ads/interactivemedia/v3/internal/zzlv.smali"
	f := &types.FileAnalysis{Path: path}
	for i, host := range imaServiceHosts {
		value := "https://" + host + "/sdk"
		f.NetworkReferences = append(f.NetworkReferences, types.NetworkReference{URL: value, Line: i + 10,
			Role: "Network endpoint", RoleEvidence: []string{path + " · SDK request API"}})
		// Detector host metadata and parsed literals describe the same SDK
		// constant; they must not manufacture an independent app witness.
		f.Matches = append(f.Matches, types.Match{Categorized: types.Categorized{Category: types.CategoryNetworkEndpoint}, Pattern: value, Metadata: map[string]string{"host": host}})
	}
	r.Files[path] = f
	return r
}

func TestIMAServiceConstantsAreContextReferencesAcrossExports(t *testing.T) {
	r := imaServiceReferenceFixture()
	hosts := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(hosts) != len(imaServiceHosts) {
		t.Fatalf("IMA references disappeared or duplicated: %+v", hosts)
	}
	for _, host := range hosts {
		if host.Role != networkrefs.IMAServiceReferenceRole || !strings.Contains(strings.Join(host.RoleEvidence, "|"), "interactivemedia/") {
			t.Fatalf("SDK request classification overrode context provenance: %+v", host)
		}
	}
	v := buildStaticIntelligence(r, hosts)
	if len(v.References) != 5 {
		t.Fatalf("IMA services not retained in Context references: %+v", v)
	}
	exports := intelligenceExports(v, time.Time{})
	for _, host := range imaServiceHosts {
		if hasIOC(v.IOCs, "domain", host) {
			t.Errorf("IMA service leaked into IOC: %s", host)
		}
		for _, format := range []string{"IOC.csv", "IOC.stix.json", "DRAFT.yar"} {
			if strings.Contains(exports[format], host) {
				t.Errorf("IMA service leaked into %s: %s", format, host)
			}
		}
	}
	var exported StaticIntelligenceView
	if err := json.Unmarshal([]byte(exports["IOC.json"]), &exported); err != nil || len(exported.References) != 5 {
		t.Fatalf("JSON lost contextual service references: %+v (%v)", exported, err)
	}
	var html strings.Builder
	NewHTMLReporter(r).buildIntelligence(&html, v)
	block := strings.Split(strings.Split(html.String(), `id="ioc-copy-block"`)[1], `</pre>`)[0]
	context := strings.Split(html.String(), `id="ioc-context-references"`)[1]
	for _, host := range imaServiceHosts {
		if strings.Contains(block, host) || !strings.Contains(context, host) {
			t.Errorf("HTML reference/copy boundary failed for %s", host)
		}
	}
}

func TestIMAServiceContextPreservesIndependentEndpointsAndBlacklist(t *testing.T) {
	for _, path := range []string{"aaa/app/Client.smali", "zzz/app/Client.smali", "config.json"} {
		t.Run(path, func(t *testing.T) {
			r := imaServiceReferenceFixture()
			app := &types.FileAnalysis{Path: path, IsAppCode: true}
			for _, host := range imaServiceHosts {
				app.NetworkReferences = append(app.NetworkReferences, types.NetworkReference{URL: "https://" + host + "/api"})
			}
			r.Files[path] = app
			v := buildStaticIntelligence(r, NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators())
			for _, host := range imaServiceHosts {
				if !hasIOC(v.IOCs, "domain", host) {
					t.Errorf("SDK context concealed independent endpoint %s", host)
				}
			}
		})
	}
	r := imaServiceReferenceFixture()
	r.ArtifactFindings = []types.ArtifactFinding{{Reason: "Malware domain: imasdk.googleapis.com (fixture)"}}
	v := buildStaticIntelligence(r, NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators())
	if !hasIOC(v.IOCs, "domain", "imasdk.googleapis.com") || len(v.References) != 4 {
		t.Fatalf("context concealed blacklist evidence: %+v", v)
	}
	r = imaServiceReferenceFixture()
	r.Findings = []finding.Finding{{RuleID: "android.dropper.remote_native_payload_staging", Evidence: []finding.Evidence{{Type: "static_call_chain", Snippet: "https://imasdk.googleapis.com/lib/agent.so", Location: finding.Location{File: "classes4.dex!/smali/com/google/ads/interactivemedia/v3/internal/zzlv.smali"}}}}}
	v = buildStaticIntelligence(r, NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators())
	if !hasIOC(v.IOCs, "domain", "imasdk.googleapis.com") {
		t.Fatalf("context concealed typed staging evidence: %+v", v)
	}
}
