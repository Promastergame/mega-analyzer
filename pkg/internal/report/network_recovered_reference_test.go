package report

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func TestRecoveredNetworkReferencesSavedReport(t *testing.T) {
	path := os.Getenv("MEGA_TEST_RECOVERED_REPORT")
	if path == "" {
		t.Skip("set MEGA_TEST_RECOVERED_REPORT to an inert saved analysis.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var result types.AnalysisResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	v := buildStaticIntelligence(&result, NewViewBuilder(&result, DefaultOptions()).buildNetworkIndicators())
	exports := intelligenceExports(v, time.Time{})
	checked := 0
	for _, file := range result.Files {
		for _, ref := range file.NetworkReferences {
			if !ref.Recovered || !strings.HasPrefix(ref.Source, "pure_static_") {
				continue
			}
			endpoint := safeNetworkEndpoint(ref.URL)
			role := networkrefs.RecoveredReferenceRole(ref)
			if endpoint == "" || role == "" {
				continue
			}
			checked++
			if isNonTransportReferenceRole(role) {
				found := false
				for _, row := range v.References {
					found = found || row.Value == endpoint || strings.Contains(strings.Join(row.RoleEvidence, " "), endpoint)
				}
				if !found || hasIOC(v.IOCs, "url", endpoint) {
					t.Errorf("saved recovered reference misclassified: %s; role=%s", endpoint, role)
				}
			} else if !hasIOC(v.IOCs, "url", endpoint) || !strings.Contains(exports["IOC.csv"], endpoint) || !strings.Contains(exports["IOC.stix.json"], endpoint) {
				t.Errorf("saved recovered candidate absent from exports: %s; role=%s", endpoint, role)
			}
		}
	}
	if checked == 0 {
		t.Fatal("saved report has no recovered pure URL references")
	}
	t.Logf("checked %d persisted recovered pure URL facts; IOC rows=%d references=%d", checked, len(v.IOCs), len(v.References))
}

func TestRecoveredExactURLProofReachesExportsWithoutPromotingHomepage(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	const path = "recovered_code/stage.dex#code/app/Config.smali"
	const endpoint = "http://198.51.100.18/private/error.php"
	const nonPHP = "https://tenant.example.es/telemetry/v3"
	const page = "https://tenant.example.es/"
	const lure = "https://cinema.example.es/"
	const dependency = "https://cdn.example.es/85"
	r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true, NetworkReferences: []types.NetworkReference{
		{URL: endpoint, Line: 42, Source: "pure_static_prefix: concrete prefix; selected return unverified", Recovered: true},
		{URL: nonPHP + "?token=private", Line: 43, Source: "pure_static_call: Lapp/Decoder;->a()Ljava/lang/String;", Recovered: true},
		{URL: page, Line: 44, Source: "pure_static_call: Lapp/Decoder;->a()Ljava/lang/String;", Recovered: true},
		{URL: lure, Line: 45, Source: "pure_static_call: Lapp/Decoder;->a()Ljava/lang/String;", Recovered: true},
		{URL: dependency, Line: 46, Source: "static_asset_decryption: assets/page.html", Recovered: true},
	}}
	// The aggregate deliberately mentions unrelated URLs at one source location.
	// It cannot override the original facts or prove any runtime connection.
	r.Findings = []finding.Finding{{RuleID: "recovered.stage_endpoints", Evidence: []finding.Evidence{{
		Type: "recovered_endpoint", Snippet: endpoint + "; " + page + "; " + lure + "; " + dependency,
		Location: finding.Location{File: path},
	}}}}
	hosts := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	v := buildStaticIntelligence(r, hosts)
	for _, want := range []string{endpoint, nonPHP} {
		if !hasIOC(v.IOCs, "url", want) {
			t.Fatalf("exact calculated URL missing: %s; %+v", want, v)
		}
	}
	for _, want := range []string{page, lure, dependency} {
		found := false
		for _, row := range v.References {
			found = found || row.Value == want || strings.Contains(strings.Join(row.RoleEvidence, " "), want)
		}
		if hasIOC(v.IOCs, "url", want) || !found {
			t.Fatalf("per-URL reference borrowed endpoint role: %s; %+v", want, v)
		}
	}
	for _, row := range v.IOCs {
		if row.Value == endpoint && (row.Role != "Configuration endpoint candidate" || !strings.Contains(row.Source, ":42") || !strings.Contains(strings.Join(row.RoleEvidence, " "), "selected return unverified")) {
			t.Fatalf("prefix proof or limitation lost: %+v", row)
		}
	}
	for _, host := range hosts {
		if host.Role == "C2 / Exfil candidate" {
			t.Fatalf("aggregate inventory invented C2: %+v", host)
		}
	}
	exports := intelligenceExports(v, time.Time{})
	for _, name := range []string{"IOC.csv", "IOC.stix.json"} {
		if !strings.Contains(exports[name], endpoint) || !strings.Contains(exports[name], nonPHP) || strings.Contains(exports[name], lure) || strings.Contains(exports[name], "cinema.example.es") || strings.Contains(exports[name], "token=private") {
			t.Fatalf("incorrect candidate/reference export %s: %s", name, exports[name])
		}
	}
}

func TestRecoveredExplicitRequestIsStrongerThanHomepageCalculation(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	const endpoint = "https://tenant.example.es/"
	r.Files["recovered_code/stage.dex#code/app/Client.smali"] = &types.FileAnalysis{NetworkReferences: []types.NetworkReference{
		{URL: endpoint, Source: "pure_static_call: decoder", Recovered: true},
		{URL: endpoint, Source: "Static URL argument context", Role: "C2 / Exfil candidate", RoleEvidence: []string{"Request$Builder.url -> POST (runtime unverified)"}, Recovered: true},
	}}
	hosts := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	v := buildStaticIntelligence(r, hosts)
	if !hasIOC(v.IOCs, "url", endpoint) || hasIOC(v.References, "url", endpoint) {
		t.Fatalf("homepage fallback hid independent exact request: %+v", v)
	}
}
