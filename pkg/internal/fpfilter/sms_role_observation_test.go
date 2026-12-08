package fpfilter

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/types"
)

func structuralSMSRoleFixture(disabled bool) *types.Match {
	m := &types.Match{Categorized: types.Categorized{Category: types.CategoryManifestCapability}, Severity: types.SeverityInfo,
		EvidenceType: "manifest_sms_role_contract", Metadata: map[string]string{
			"rule_id": "manifest.default_sms_app_role", "finding_kind": "inventory", "role": "android.app.role.SMS", "grant_status": "not_established",
			"eligibility_status": "enabled_manifest_contract", "component_contract": "SENDTO (sms, smsto, mms, mmsto): .Compose\nSMS_DELIVER / BROADCAST_SMS: .Sms\nWAP_PUSH_DELIVER / BROADCAST_WAP_PUSH: .Mms\nRESPOND_VIA_MESSAGE / SEND_RESPOND_VIA_MESSAGE: .Respond",
		}}
	if disabled {
		m.Metadata["eligibility_status"], m.Metadata["disabled_components"] = "requires_component_enablement", ".Compose, .Sms, .Mms, .Respond"
	}
	return m
}

func TestStructuralSMSRoleInventoryThresholdAndStrictMode(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		for _, strict := range []bool{false, true} {
			m := structuralSMSRoleFixture(disabled)
			cf := NewClassifier(nil, nil).Classify(m, "AndroidManifest.xml")
			if cf.Verdict != types.VerdictObservation || cf.OriginalScore != 0 || cf.FinalScore != 0 {
				t.Fatalf("structural inventory gained risk score: %+v", cf)
			}
			out := NewSuppressionEngine(&config.FPFilterConfig{Enabled: true, MinScore: .55, StrictMode: strict}).Process([]types.ClassifiedFinding{cf})
			if strict && len(out.SuppressedFindings) != 1 || !strict && len(out.ClassifiedFindings) != 1 {
				t.Errorf("disabled=%v strict=%v: incorrect structural inventory visibility: %+v", disabled, strict, out)
			}
		}
	}
}

func TestStructuralSMSRoleExceptionIsNarrow(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*types.Match)
	}{
		{"other rule", func(m *types.Match) { m.Metadata["rule_id"] = "manifest.sms_boot_receiver_declarations" }},
		{"other evidence", func(m *types.Match) { m.EvidenceType = "keyword" }},
		{"other kind", func(m *types.Match) { m.Metadata["finding_kind"] = "vulnerability" }},
		{"missing contract", func(m *types.Match) { delete(m.Metadata, "component_contract") }},
		{"incomplete contract", func(m *types.Match) {
			m.Metadata["component_contract"] = strings.Split(m.Metadata["component_contract"], "\n")[0]
		}},
		{"empty component", func(m *types.Match) {
			m.Metadata["component_contract"] = strings.Replace(m.Metadata["component_contract"], "BROADCAST_WAP_PUSH: .Mms", "BROADCAST_WAP_PUSH: ", 1)
		}},
		{"unknown eligibility", func(m *types.Match) { delete(m.Metadata, "eligibility_status") }},
		{"unsubstantiated disabled state", func(m *types.Match) { m.Metadata["eligibility_status"] = "requires_component_enablement" }},
		{"other role", func(m *types.Match) { m.Metadata["role"] = "android.app.role.DIALER" }},
		{"claimed grant", func(m *types.Match) { m.Metadata["grant_status"] = "granted" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := structuralSMSRoleFixture(false)
			tc.mutate(m)
			if isStructuralSMSRoleObservation(m) {
				t.Fatal("incomplete or unrelated observation bypassed the threshold")
			}
			cf := types.ClassifiedFinding{Original: m, Verdict: types.VerdictObservation}
			out := NewSuppressionEngine(nil).Process([]types.ClassifiedFinding{cf})
			if len(out.SuppressedFindings) != 1 {
				t.Fatal("low-score unrelated observation became visible")
			}
		})
	}
}
