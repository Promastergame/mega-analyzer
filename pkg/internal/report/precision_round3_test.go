package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestConfigurationWebReferenceIsSeparateFromIOCExports(t *testing.T) {
	r := types.NewAnalysisResult("app.apk")
	path := "assets/0.bt!/server_config.json"
	r.Files[path] = &types.FileAnalysis{Path: path, RecoveredStrings: []string{"https://official.example/product", "ws://198.51.100.52:8889"},
		NetworkReferences: []types.NetworkReference{
			{URL: "https://official.example/product", Source: "Decoded JSON field $.webUrl", Role: "Web reference from configuration", Recovered: true},
			{URL: "ws://198.51.100.52:8889", Source: "Decoded JSON field $.serverUrl", Role: "Configuration endpoint candidate", Recovered: true},
		}}
	hosts := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(hosts) != 2 || hosts[0].Value != "198.51.100.52" || hosts[0].Role != "Configuration endpoint candidate" || hosts[1].Role != "Web reference from configuration" || !strings.Contains(strings.Join(hosts[1].RoleEvidence, "|"), "$.webUrl") {
		t.Fatalf("lost field roles/provenance: %+v", hosts)
	}
	v := buildStaticIntelligence(r, hosts)
	if hasIOC(v.IOCs, "domain", "official.example") || !hasIOC(v.IOCs, "ip_address", "198.51.100.52") || len(v.References) != 1 || v.References[0].Value != "official.example" {
		t.Fatalf("reference/indicator boundary: %+v", v)
	}
	exports := intelligenceExports(v, time.Time{})
	for _, name := range []string{"IOC.csv", "IOC.stix.json", "DRAFT.yar"} {
		if strings.Contains(exports[name], "official.example") {
			t.Errorf("web reference entered %s", name)
		}
	}
	var exported StaticIntelligenceView
	if err := json.Unmarshal([]byte(exports["IOC.json"]), &exported); err != nil || len(exported.References) != 1 || !strings.Contains(strings.Join(exported.References[0].RoleEvidence, "|"), "$.webUrl") || hasIOC(exported.IOCs, "domain", "official.example") {
		t.Fatalf("JSON lost reference separation: %+v, %v", exported, err)
	}
	var html strings.Builder
	NewHTMLReporter(r).buildIntelligence(&html, v)
	block := strings.Split(strings.Split(html.String(), `id="ioc-copy-block"`)[1], `</pre>`)[0]
	if strings.Contains(block, "official.example") || !strings.Contains(html.String(), `id="ioc-context-references"`) {
		t.Fatal("HTML copy block still contains the contextual web reference")
	}
}

func TestConfigurationReferenceDoesNotOverrideIndependentEndpointOrBlacklist(t *testing.T) {
	r := types.NewAnalysisResult("app.apk")
	r.Files["config.json"] = &types.FileAnalysis{Path: "config.json", NetworkReferences: []types.NetworkReference{
		{URL: "https://shared.example/help", Role: "Web reference from configuration"},
		{URL: "https://shared.example/api", Role: "Configuration endpoint candidate"},
	}}
	hosts := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(hosts) != 1 || hosts[0].Role != "Configuration endpoint candidate" || !hasIOC(buildStaticIntelligence(r, hosts).IOCs, "domain", "shared.example") {
		t.Fatalf("endpoint evidence suppressed by web field: %+v", hosts)
	}
	v := buildStaticIntelligence(r, []NetworkIndicatorView{{Kind: "domain", Value: "blacklisted.example", Role: "Web reference from configuration", Blacklisted: true}})
	if !hasIOC(v.IOCs, "domain", "blacklisted.example") {
		t.Fatal("reference context concealed a blacklist hit")
	}
	r.Files["smali/app/Client.smali"] = &types.FileAnalysis{Path: "smali/app/Client.smali", IsAppCode: true,
		SmaliClass: &types.SmaliClass{Name: "app.Client", Methods: []types.SmaliMethod{{Name: "request", Body: []string{
			`const-string v1, "https://shared.example/api"`,
			`invoke-virtual {v0, v1}, Lokhttp3/Request$Builder;->url(Ljava/lang/String;)Lokhttp3/Request$Builder;`,
		}}}}}
	roles := buildHostRoleIndex(r)
	if roles["shared.example"].role != "Network endpoint" {
		t.Fatalf("web reference concealed independently traced request: %+v", roles)
	}
}

func TestConfigurationWebFieldDoesNotSuppressUnmodeledURLUse(t *testing.T) {
	for _, second := range []*types.FileAnalysis{
		{NetworkReferences: []types.NetworkReference{{URL: "https://shared.example/api", Source: "URLConnection endpoint"}}},
		{NetworkReferences: []types.NetworkReference{{URL: "https://shared.example/page", Source: "independent resource URL"}}},
	} {
		r := types.NewAnalysisResult("app.apk")
		r.Files["config.json"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{{URL: "https://shared.example/page", Role: "Web reference from configuration"}}}
		r.Files["other.bin"] = second
		hosts := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
		if !hasIOC(buildStaticIntelligence(r, hosts).IOCs, "domain", "shared.example") {
			t.Fatalf("web field overrode independent URL evidence: %+v", hosts)
		}
	}
	r := types.NewAnalysisResult("app.apk")
	r.Files["config.json"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{{URL: "wss://socket.example/control", Role: "Web reference from configuration"}}}
	if !hasIOC(buildStaticIntelligence(r, NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()).IOCs, "domain", "socket.example") {
		t.Fatal("WebSocket transport hidden by web field role")
	}
}

func TestRecoveredJSONCountVisibleWithoutExecutablePayloads(t *testing.T) {
	summary := &types.CodeRecoverySummary{Status: "analyzed", Artifacts: []types.RecoveredArtifact{{Kind: "json"}, {Kind: "json"}, {Kind: "json"}}}
	if recoveredConfigCount(summary) != 3 {
		t.Fatal("recovered JSONs absent from recovery counts")
	}
	var html strings.Builder
	NewHTMLReporter(nil).WithMarkdownOptions(russianOptions()).buildCodeRecovery(&html, summary, nil)
	md := NewMarkdownRenderer(DefaultOptions()).Render(ReportView{CodeRecovery: summary})
	if !strings.Contains(html.String(), `<dt>JSON-конфигурации</dt><dd>3</dd>`) || !strings.Contains(md, "Recovered JSON configurations: **3**") {
		t.Fatalf("config count absent: html=%s md=%s", html.String(), md)
	}
}

func TestRepeatedStaticPathHeadersShowDistinctLocations(t *testing.T) {
	r := types.NewAnalysisResult("app.apk")
	for _, line := range []int{60, 68} {
		r.Findings = append(r.Findings, finding.FromLegacy(finding.LegacyInput{RuleID: "dataflow.intent_redirection", Kind: finding.KindVulnerability,
			Title: "Static path: ipc_or_deep_link_to_component_hijack", Location: finding.Location{File: "smali/app/Router.smali", Line: line}}))
	}
	items := NewViewBuilder(r, DefaultOptions()).buildTypedFindings()
	if len(items) != 2 || items[0].Title == items[1].Title || !strings.Contains(items[0].Title, "Router.smali:") || r.Findings[0].Title != "Static path: ipc_or_deep_link_to_component_hijack" {
		t.Fatalf("header locations not disambiguated or raw finding mutated: %+v", items)
	}
}

func TestHighAndroidTypedFindingsReachSummarySections(t *testing.T) {
	r := types.NewAnalysisResult("app.apk")
	r.Findings = []finding.Finding{
		finding.FromLegacy(finding.LegacyInput{RuleID: "android.phishing.targeted_password_overlay_injection", Kind: finding.KindMalware, Title: "Targeted password overlays", Description: "Overlay and WebView evidence", Severity: "high"}),
		finding.FromLegacy(finding.LegacyInput{RuleID: "android.rat.network_command_dispatcher", Kind: finding.KindMalware, Title: "Network command dispatcher", Severity: "high"}),
		finding.FromLegacy(finding.LegacyInput{RuleID: "android.credential.device_lock_capture_upload", Kind: finding.KindMalware, Title: "Device lock credential capture", Severity: "high"}),
		finding.FromLegacy(finding.LegacyInput{RuleID: "android.persistence.device_admin_removal_resistance", Kind: finding.KindMalware, Title: "Device administrator removal resistance", Severity: "high"}),
		finding.FromLegacy(finding.LegacyInput{RuleID: "android.otp.notification_content_suppression", Kind: finding.KindMalware, Title: "OTP notification content suppression", Severity: "high"}),
		finding.FromLegacy(finding.LegacyInput{RuleID: "android.dropper.remote_native_payload_staging", Kind: finding.KindMalware, Title: "Remote native payload staging", Severity: "high"}),
		finding.FromLegacy(finding.LegacyInput{RuleID: "android.control.wireless_adb_spake2_tls_pairing", Kind: finding.KindMalware, Title: "Wireless ADB SPAKE2/TLS pairing", Severity: "high"}),
		finding.FromLegacy(finding.LegacyInput{RuleID: "android.evasion.activity_alias_identity_switching", Kind: finding.KindMalware, Title: "Activity alias identity switching", Severity: "high"}),
	}

	view := NewViewBuilder(r, DefaultOptions()).Build()
	if len(view.RuleFindings) != 8 || len(view.BankingThreats) != 2 {
		t.Fatalf("typed HIGH findings missing from summary sections: rules=%+v banking=%+v", view.RuleFindings, view.BankingThreats)
	}
	bankingIDs := map[string]bool{}
	for _, item := range view.BankingThreats {
		bankingIDs[item.RuleID] = true
	}
	if !bankingIDs["android.phishing.targeted_password_overlay_injection"] || !bankingIDs["android.otp.notification_content_suppression"] {
		t.Fatalf("unexpected banking summary: %+v", view.BankingThreats)
	}
	for _, id := range []string{
		"android.rat.network_command_dispatcher",
		"android.credential.device_lock_capture_upload",
		"android.persistence.device_admin_removal_resistance",
		"android.otp.notification_content_suppression",
		"android.dropper.remote_native_payload_staging",
		"android.control.wireless_adb_spake2_tls_pairing",
		"android.evasion.activity_alias_identity_switching",
	} {
		found := false
		for _, item := range view.RuleFindings {
			found = found || item.RuleID == id && item.Severity == "high"
		}
		if !found {
			t.Errorf("%s missing from high rule-summary cards", id)
		}
	}
	wantMetadata := map[string]string{
		"android.phishing.targeted_password_overlay_injection": "T1417.002",
		"android.rat.network_command_dispatcher":               "T1437.001",
		"android.credential.device_lock_capture_upload":        "T1417",
		"android.persistence.device_admin_removal_resistance":  "T1626.001",
		"android.otp.notification_content_suppression":         "T1517",
		"android.dropper.remote_native_payload_staging":        "T1407",
	}
	for _, item := range append(append([]RuleFindingView(nil), view.RuleFindings...), view.BankingThreats...) {
		if technique := wantMetadata[item.RuleID]; technique != "" {
			if !strings.Contains(item.References, technique) || strings.TrimSpace(item.Tags) == "" {
				t.Errorf("%s missing supported source or behavior tags: %+v", item.RuleID, item)
			}
			if item.HasScore {
				t.Errorf("%s was assigned an unsupported numeric rule score: %+v", item.RuleID, item)
			}
		}
	}
	if len(r.Findings) != 8 || r.Findings[0].Title != "Targeted password overlays" {
		t.Fatal("report projection mutated canonical typed findings")
	}
	for _, item := range view.RuleFindings {
		if item.HasScore {
			t.Errorf("typed finding was assigned an invented rule score: %+v", item)
		}
	}
	var html strings.Builder
	reporter := NewHTMLReporter(r)
	reporter.buildRuleFindingsSection(&html, HTMLReportView{Report: view})
	reporter.buildBankingThreatsSection(&html, HTMLReportView{Report: view})
	for _, id := range []string{"android.phishing.targeted_password_overlay_injection", "android.rat.network_command_dispatcher", "android.otp.notification_content_suppression", "android.dropper.remote_native_payload_staging", "android.control.wireless_adb_spake2_tls_pairing", "android.evasion.activity_alias_identity_switching"} {
		if !strings.Contains(html.String(), id) {
			t.Errorf("HTML summary section omitted %s", id)
		}
	}
	if !strings.Contains(html.String(), "Rule score: —") {
		t.Fatal("HTML implied a rule score for typed behavior findings")
	}
	if !strings.Contains(html.String(), "Sources") || !strings.Contains(html.String(), "T1417.002") || !strings.Contains(html.String(), "command-and-control, websocket, remote-control") {
		t.Fatal("HTML summary omitted typed behavior sources or tags")
	}
	markdown := NewMarkdownRenderer(DefaultOptions()).Render(view)
	if !strings.Contains(markdown, "android.phishing.targeted_password_overlay_injection") || !strings.Contains(markdown, "android.rat.network_command_dispatcher") ||
		!strings.Contains(markdown, "android.otp.notification_content_suppression") || !strings.Contains(markdown, "android.dropper.remote_native_payload_staging") ||
		!strings.Contains(markdown, "android.control.wireless_adb_spake2_tls_pairing") || !strings.Contains(markdown, "android.evasion.activity_alias_identity_switching") ||
		!strings.Contains(markdown, "| — |") || !strings.Contains(markdown, "T1417.002") {
		t.Fatal("Markdown summaries omitted typed findings or represented their scores as known")
	}
}

func TestHighMachineCodeFindingAppearsInFindingDetails(t *testing.T) {
	r := types.NewAnalysisResult("app.apk")
	target := "assets/recovered/libmedia_codec.so"
	r.Files[target] = &types.FileAnalysis{Path: target, Matches: []types.Match{{
		Context:  "Embedded Go reverse proxy",
		Metadata: map[string]string{"finding_kind": string(finding.KindMalware)},
	}}}
	r.MachineCodeReports = []types.MachineCodeReport{{
		Target: target,
		Findings: []types.MachineCodeFinding{
			{RuleID: "native.go_frpc", Category: "go_frpc", Severity: "high", Confidence: "high", Title: "Embedded Go reverse proxy", Description: "FRP reverse proxy behavior in executable ELF", Evidence: "go-frpc"},
			{Category: "format_string", Severity: "medium", Title: "Possible format string", Evidence: "printf"},
		},
	}}

	view := NewViewBuilder(r, DefaultOptions()).Build()
	if len(view.TypedFindings) != 1 {
		t.Fatalf("typed findings = %+v, want only the high native finding", view.TypedFindings)
	}
	item := view.TypedFindings[0]
	if item.RuleID != "native.go_frpc" || item.Severity != "high" || item.File != target || item.Confidence <= 0 || item.Kind != string(finding.KindMalware) {
		t.Fatalf("native headline finding was not projected accurately: %+v", item)
	}
	var html strings.Builder
	(&HTMLReporter{mdOpts: russianOptions()}).buildFindingExplanations(&html, view.TypedFindings)
	if !strings.Contains(html.String(), "libmedia_codec.so") || !strings.Contains(html.String(), "Embedded Go reverse proxy") {
		t.Fatalf("Finding details omitted the native headline finding: %s", html.String())
	}
}

func TestDEXDataflowDoesNotAppearInBinaryArtifactSummary(t *testing.T) {
	r := types.NewAnalysisResult("app.apk")
	r.Findings = []finding.Finding{finding.FromLegacy(finding.LegacyInput{
		RuleID: "dataflow.intent_redirection", Kind: finding.KindVulnerability, Title: "Static path: intent redirection",
		Severity: "high", Location: finding.Location{File: "smali/app/Router.smali", Line: 60},
	})}

	view := NewViewBuilder(r, DefaultOptions()).Build()
	if len(view.EngineFindings) != 0 || len(view.ArtifactFindings) != 0 {
		t.Fatalf("DEX dataflow was classified as a binary artifact: engine=%+v artifacts=%+v", view.EngineFindings, view.ArtifactFindings)
	}
	if len(view.TypedFindings) != 1 || view.TypedFindings[0].RuleID != "dataflow.intent_redirection" {
		t.Fatalf("DEX dataflow disappeared from finding details: %+v", view.TypedFindings)
	}
}
