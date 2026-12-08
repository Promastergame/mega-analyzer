package pipeline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func recoveredIndividualEndpointEvidence(item finding.Finding) map[string]finding.Evidence {
	values := map[string]finding.Evidence{}
	for _, evidence := range item.Evidence {
		if evidence.Type == "recovered_endpoint" && strings.HasPrefix(evidence.Snippet, "http") && !strings.Contains(evidence.Snippet, " ") {
			values[evidence.Snippet] = evidence
		}
	}
	return values
}

func TestRecoveredEndpointFindingIncludesReferenceOnlyCandidateAndDeduplicatesClasses(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	const base = "recovered_code/stage.dex#code/app/"
	const matched = "https://control.example.es/errors/log"
	const onlyReference = "https://control.example.es/api/default"
	const defaultProof = "pure_static_prefix: calculated URL; SharedPreferences literal default candidate; runtime override and selected return unverified"
	r.Files[base+"Decoder.smali"] = &types.FileAnalysis{IsAppCode: true,
		NetworkReferences: []types.NetworkReference{{URL: matched, Line: 40, Source: "pure_static_prefix: concrete prefix; selected return unverified", Recovered: true}},
		Matches: []types.Match{
			{Pattern: matched, Line: 41, Categorized: types.Categorized{Category: types.CategoryCleartextTraffic}},
			{Pattern: matched, Line: 41, Categorized: types.Categorized{Category: types.CategorySuspiciousURL}},
		}}
	r.Files[base+"Client.smali"] = &types.FileAnalysis{IsAppCode: true,
		NetworkReferences: []types.NetworkReference{
			{URL: onlyReference, Line: 72, Source: defaultProof, Recovered: true},
			{URL: onlyReference, Line: 72, Source: defaultProof, Recovered: true},
		}}
	items := recoveredEndpointFindings(r)
	if len(items) != 1 || !strings.Contains(items[0].Description, "contains 2 external endpoint") {
		t.Fatalf("reference-only candidate missing: %+v", items)
	}
	item := items[0]
	urls := recoveredIndividualEndpointEvidence(item)
	if len(urls) != 2 || urls[onlyReference].Location.File != base+"Client.smali" || urls[onlyReference].Location.Line != 72 {
		t.Fatalf("individual URL source/line missing: %+v", urls)
	}
	if strings.Count(item.Evidence[0].Snippet, "app.Decoder") != 1 || strings.Count(item.Evidence[0].Snippet, "app.Client") != 1 {
		t.Fatalf("duplicate match categories repeated referenced-by classes: %s", item.Evidence[0].Snippet)
	}
	proofCount := 0
	for _, evidence := range item.Evidence {
		if evidence.Type == "recovered_endpoint_provenance" && evidence.Snippet == defaultProof {
			proofCount++
		}
	}
	if proofCount != 1 || item.Explanation == nil || !strings.Contains(strings.Join(item.Explanation.Limitations, " "), "does not prove the request") {
		t.Fatalf("default proof was repeated/lost or runtime limitation changed: %+v", item)
	}
}

func TestRecoveredEndpointFindingKeepsEveryURLBeyondSummaryLimit(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	file := &types.FileAnalysis{IsAppCode: true}
	for i := 0; i < 11; i++ {
		file.NetworkReferences = append(file.NetworkReferences, types.NetworkReference{
			URL: fmt.Sprintf("https://control.example.es/endpoint/%02d", i), Line: i + 10,
			Source: "pure_static_call: decoder", Recovered: true,
		})
	}
	r.Files["recovered_code/stage.dex#code/app/Config.smali"] = file
	items := recoveredEndpointFindings(r)
	if len(items) != 1 || !strings.Contains(items[0].Description, "contains 11 external endpoint") || !strings.Contains(items[0].Description, "And 3 more") {
		t.Fatalf("bounded summary lost total candidate count: %+v", items)
	}
	if urls := recoveredIndividualEndpointEvidence(items[0]); len(urls) != 11 {
		t.Fatalf("summary limit silently discarded individual URL evidence: %+v", urls)
	}
}

func TestRecoveredEndpointFindingReferenceInputRequiresConcreteCandidateRole(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	for _, tc := range []struct {
		name string
		ref  types.NetworkReference
	}{
		{"homepage", types.NetworkReference{URL: "https://cinema.example.es/", Source: "pure_static_call: decoder", Recovered: true}},
		{"asset", types.NetworkReference{URL: "https://cdn.example.es/asset", Source: "static_asset_decryption: page.html", Recovered: true}},
		{"diagnostic", types.NetworkReference{URL: "https://issuetracker.google.com/issues/new?component=413107", Source: "pure_static_prefix: decoder", Recovered: true}},
		{"unknown", types.NetworkReference{URL: "https://unknown.example.es/api", Source: "unknown decoder", Recovered: true}},
		{"ordinary", types.NetworkReference{URL: "https://ordinary.example.es/api", Source: "pure_static_call: decoder"}},
	} {
		r.Files["recovered_code/stage.dex#code/app/"+tc.name+".smali"] = &types.FileAnalysis{IsAppCode: true, NetworkReferences: []types.NetworkReference{tc.ref}}
	}
	r.Files["smali/app/Outer.smali"] = &types.FileAnalysis{IsAppCode: true, NetworkReferences: []types.NetworkReference{{
		URL: "https://outer.example.es/api", Source: "pure_static_call: decoder", Recovered: true,
	}}}
	if got := recoveredEndpointFindings(r); len(got) != 0 {
		t.Fatalf("context, unknown proof or outer code became a recovered endpoint finding: %+v", got)
	}
}

func TestRecoveredEndpointFindingSavedReport(t *testing.T) {
	report := os.Getenv("MEGA_TEST_RECOVERED_ENDPOINTS_REPORT")
	if report == "" {
		t.Skip("set MEGA_TEST_RECOVERED_ENDPOINTS_REPORT to a saved inert analysis.json")
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var result types.AnalysisResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	expected := os.Getenv("MEGA_TEST_RECOVERED_ENDPOINTS_EXPECTED")
	if expected == "" {
		expected = filepath.Join(filepath.Dir(filepath.Dir(report)), "expected-static-manifest.json")
	}
	data, err = os.ReadFile(expected)
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		URLs []struct{ Value, Classification string }
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	items := recoveredEndpointFindings(&result)
	if len(items) != 1 {
		t.Fatalf("expected one recovered endpoint aggregate: %+v", items)
	}
	item := items[0]
	urls := recoveredIndividualEndpointEvidence(item)
	want := 0
	for _, expected := range manifest.URLs {
		if expected.Classification == "candidate" {
			want++
			if _, ok := urls[expected.Value]; !ok || !strings.Contains(item.Description, expected.Value) {
				t.Errorf("known independently decoded candidate absent: %s", expected.Value)
			}
		} else if _, ok := urls[expected.Value]; ok {
			t.Errorf("known web/lure reference became endpoint: %s", expected.Value)
		}
	}
	if len(urls) != want {
		t.Errorf("unexpected candidate count: got %d want %d; %+v", len(urls), want, urls)
	}
	for _, entry := range strings.Split(item.Evidence[0].Snippet, "; ") {
		_, names, ok := strings.Cut(entry, " — referenced by ")
		if !ok {
			continue
		}
		seen := map[string]bool{}
		for _, name := range strings.Split(names, ", ") {
			if seen[name] {
				t.Errorf("duplicate referenced-by class: %s", name)
			}
			seen[name] = true
		}
	}
	t.Logf("complete saved result: %s", item.Description)
	t.Logf("aggregate source evidence: %s", item.Evidence[0].Snippet)
}
