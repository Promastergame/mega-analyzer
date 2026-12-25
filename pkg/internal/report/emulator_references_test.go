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

func TestEmulatorPolicyAndTransportStayContextAcrossExports(t *testing.T) {
	for _, context := range []string{"policy", "request", "staging"} {
		t.Run(context, func(t *testing.T) {
			r := types.NewAnalysisResult("emulator.apk")
			r.Files["res/8G.xml"] = &types.FileAnalysis{Path: "res/8G.xml", NetworkReferences: []types.NetworkReference{{
				URL: "10.0.2.2", Source: "network-security-config/domain", Role: "Network security policy domain",
				RoleEvidence: []string{"res/8G.xml:1 · domain-config cleartextTrafficPermitted=true"},
			}}}
			if context == "request" {
				r.Files["smali/app/Client.smali"] = &types.FileAnalysis{IsAppCode: true, NetworkReferences: []types.NetworkReference{{
					URL: "http://10.0.2.2:8080/api", Role: "C2 / Exfil candidate", RoleEvidence: []string{"smali/app/Client.smali:5 · request argument"},
				}}}
			}
			if context == "staging" {
				r.Findings = []finding.Finding{{RuleID: "android.dropper.remote_native_payload_staging", Evidence: []finding.Evidence{{
					Type: "static_call_chain", Snippet: "http://10.0.2.2:8080/lib/agent.so", Location: finding.Location{File: "smali/app/Client.smali", Line: 5},
				}}}}
			}
			// A nearby private address is an independently supplied endpoint.
			r.Files["assets/config.json"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{{URL: "http://10.0.2.20:8080/api"}}}
			hosts := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
			v := buildStaticIntelligence(r, hosts)
			if !hasIOC(v.References, "ip_address", "10.0.2.2") || !hasIOC(v.IOCs, "ip_address", "10.0.2.20") {
				t.Fatalf("local alias or independent private endpoint misclassified: %+v", v)
			}
			for _, ref := range v.References {
				if ref.Value == "10.0.2.2" && (ref.Role != networkrefs.LocalEmulatorAddressRole || len(ref.RoleEvidence) == 0) {
					t.Fatalf("local reference lost its role or policy/use evidence: %+v", ref)
				}
			}
			exports := intelligenceExports(v, time.Time{})
			for _, name := range []string{"IOC.csv", "IOC.stix.json", "DRAFT.yar"} {
				if strings.Contains(exports[name], "10.0.2.2:") || strings.Contains(exports[name], "\"10.0.2.2\"") || strings.Contains(exports[name], ",10.0.2.2,") {
					t.Errorf("emulator host or URL leaked into %s", name)
				}
			}
			var exported StaticIntelligenceView
			if err := json.Unmarshal([]byte(exports["IOC.json"]), &exported); err != nil || hasIOC(exported.IOCs, "ip_address", "10.0.2.2") || !hasIOC(exported.References, "ip_address", "10.0.2.2") {
				t.Fatalf("JSON reference boundary failed: %+v (%v)", exported, err)
			}
			var html strings.Builder
			NewHTMLReporter(r).buildIntelligence(&html, v)
			block := strings.Split(strings.Split(html.String(), `id="ioc-copy-block"`)[1], `</pre>`)[0]
			refs := strings.Split(html.String(), `id="ioc-context-references"`)[1]
			if strings.Contains(block, "\t10.0.2.2\t") || strings.Contains(block, "http://10.0.2.2:") || !strings.Contains(refs, "10.0.2.2") || !strings.Contains(refs, networkrefs.LocalEmulatorAddressRole) {
				t.Fatal("HTML reference/copy boundary failed")
			}
		})
	}
}
