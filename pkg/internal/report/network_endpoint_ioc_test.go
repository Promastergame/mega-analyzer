package report

import (
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestConfigurationTransportIOCIncludesFullWebSocketEndpoint(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	const endpoint = "ws://198.51.100.52:8889/control"
	r.Files["assets/3.bt!/monitor_config.json"] = &types.FileAnalysis{
		Path:              "assets/3.bt!/monitor_config.json",
		NetworkReferences: []types.NetworkReference{{URL: endpoint + "?token=private", Source: "Decoded JSON field $.serverUrl", Role: "Configuration endpoint candidate", Recovered: true}},
	}
	hosts := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	intelligence := buildStaticIntelligence(r, hosts)
	if !hasIOC(intelligence.IOCs, "url", endpoint) || !hasIOC(intelligence.IOCs, "ip_address", "198.51.100.52") {
		t.Fatalf("transport candidate lost its exact safe endpoint or host: hosts=%+v iocs=%+v", hosts, intelligence.IOCs)
	}
	exports := intelligenceExports(intelligence, time.Time{})
	if !strings.Contains(exports["IOC.csv"], endpoint) || !strings.Contains(exports["IOC.stix.json"], endpoint) || strings.Contains(exports["IOC.json"], "token=private") {
		t.Fatalf("endpoint was omitted from IOC exports or sensitive query leaked: %+v", exports)
	}
	var html strings.Builder
	NewHTMLReporter(r).buildIntelligence(&html, intelligence)
	if !strings.Contains(html.String(), endpoint) {
		t.Fatal("full WebSocket URL is absent from the HTML IOC summary")
	}
}

func TestNativeStagingFindingEndpointEntersIOCWithTransportRole(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	const endpoint = "https://controller.example.es/lib/agent.so"
	r.Findings = []finding.Finding{{RuleID: "android.dropper.remote_native_payload_staging", Evidence: []finding.Evidence{{
		Type: "static_call_chain", Snippet: endpoint + "?build=sample", Location: finding.Location{File: "smali/app/Downloader.smali", Line: 42},
	}}}}
	hosts := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	intelligence := buildStaticIntelligence(r, hosts)
	if !hasIOC(intelligence.IOCs, "url", endpoint) {
		t.Fatalf("staging source URL missing from IOC summary: hosts=%+v iocs=%+v", hosts, intelligence.IOCs)
	}
	for _, item := range hosts {
		if item.Value == "controller.example.es" && item.Role != "C2 / Exfil candidate" {
			t.Fatalf("staging evidence did not annotate endpoint role: %+v", item)
		}
	}
}
