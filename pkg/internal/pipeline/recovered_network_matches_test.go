package pipeline

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func TestRecoveredIPLookupRescanPreservesSourceSitesWithoutSyntheticCopies(t *testing.T) {
	p := newDeobfTestPipeline(t)
	const path = "recovered_code/stage.dex#code/app/Config.smali"
	values := []string{"https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip", "http://checkip.amazonaws.com"}
	var content strings.Builder
	for _, value := range values {
		content.WriteString("const-string v0, \"" + value + "\"\n")
	}
	f := &types.FileAnalysis{Path: path, IsAppCode: true, RecoveredStrings: append([]string(nil), values...)}
	text := content.String()
	NewEndpointDetector().Detect(&FileDetectContext{Content: []byte(text), ContentLower: []byte(strings.ToLower(text)), LineOffsets: types.NewLineOffsets([]byte(text))}, f)
	if len(f.Matches) != 4 {
		t.Fatalf("fixture did not produce four context records: %+v", f.Matches)
	}
	// Two real call sites remain separate even when they have the same URL.
	otherSite := f.Matches[0]
	otherSite.Line = 100
	f.Matches = append(f.Matches, otherSite)
	original := append([]types.Match(nil), f.Matches...)
	for pass := 0; pass < 2; pass++ {
		p.rescanRecoveredContent(context.Background(), f, FileJob{Path: path, RelPath: path, Type: types.FileTypeSmali})
		var contexts []types.Match
		for _, m := range f.Matches {
			if m.Metadata["rule_id"] == "network.external_ip_lookup" {
				contexts = append(contexts, m)
			}
		}
		if !reflect.DeepEqual(contexts, original) {
			t.Fatalf("pass %d changed located evidence or added synthetic copies: %+v", pass, contexts)
		}
		if len(f.NetworkReferences) != 4 || !reflect.DeepEqual(f.RecoveredStrings, values) {
			t.Fatalf("pass %d lost decoded values or duplicated references: %+v / %v", pass, f.NetworkReferences, f.RecoveredStrings)
		}
	}
}

func TestRecoveredIPLookupRescanKeepsNewValuesAndIndependentEvidence(t *testing.T) {
	contextMatch := func(value string) types.Match {
		return types.Match{Category: types.CategoryNetwork, Pattern: value, EvidenceType: "address_inventory", Metadata: map[string]string{
			"finding_kind": "inventory", "network_role": networkrefs.ExternalIPLookupRole, "rule_id": "network.external_ip_lookup",
		}}
	}
	const value = "https://api.ipify.org"
	original := contextMatch(value)
	newValue := contextMatch(value + "/different")
	independent := contextMatch(value)
	independent.Metadata = map[string]string{"rule_id": "network.request_evidence", "network_role": "Network endpoint"}
	f := &types.FileAnalysis{Matches: []types.Match{original, original, newValue, independent}, NetworkReferences: []types.NetworkReference{
		{URL: value, Line: 20, Role: networkrefs.ExternalIPLookupRole, Source: "Known network context"},
		{URL: value, Role: networkrefs.ExternalIPLookupRole, Source: "Known network context"},
		{URL: value, Line: 30, Recovered: true, Source: "pure_static_call: exact decoder"},
		{URL: value, Line: 40, Source: "Static URL argument context", Role: "Network endpoint"},
	}}
	dedupeRescannedNetworkContext(f, 1, 1)
	if len(f.Matches) != 3 || f.Matches[1].Pattern != newValue.Pattern || f.Matches[2].Metadata["rule_id"] != "network.request_evidence" {
		t.Fatalf("distinct URL or independent evidence was discarded: %+v", f.Matches)
	}
	if len(f.NetworkReferences) != 3 || !f.NetworkReferences[1].Recovered || f.NetworkReferences[2].Role != "Network endpoint" {
		t.Fatalf("decoder proof or request evidence was discarded: %+v", f.NetworkReferences)
	}
}
