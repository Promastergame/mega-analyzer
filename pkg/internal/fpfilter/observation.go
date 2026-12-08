package fpfilter

import (
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// Detector-provided semantics take precedence over a keyword score. A
// capability or protection remains useful inventory even at high severity.
func isObservation(match *types.Match) bool {
	if match == nil {
		return false
	}
	switch strings.ToLower(match.Metadata["finding_kind"]) {
	case "inventory", "hardening":
		return true
	case "malware", "vulnerability":
		return false
	}
	if match.Explanation != nil && match.Explanation.Status == "observation" {
		return true
	}
	switch match.Category {
	case types.CategorySecurity, types.CategorySignatureCheck,
		types.CategoryIntegrityCheck, types.CategoryTamperDetection,
		types.CategoryHashCheck, types.CategoryRootDetection,
		types.CategoryEmulatorDetection, types.CategoryDebugDetection,
		types.CategorySafetyNet, types.CategoryPlayIntegrity,
		types.CategorySSLPinning, types.CategoryCertCheck,
		types.CategoryAntiHook, types.CategoryAntiXposed:
		return true
	}
	return false
}

// A byte-level format mismatch is analysis coverage, not a low-confidence
// keyword guess. Keep it visible in ordinary mode without inventing a score.
func isNativeFormatObservation(match *types.Match) bool {
	return match != nil && match.Category == types.CategoryNative && !match.IsCritical && match.Score == 0 && match.Severity == types.SeverityInfo &&
		match.EvidenceType == "native_format" && match.Metadata["rule_id"] == "native.so_non_elf" && match.Metadata["finding_kind"] == "inventory" && len(match.Evidence) > 0
}

func isStructuralObservation(match *types.Match) bool {
	return isStructuralSMSRoleObservation(match) || isNativeFormatObservation(match)
}

// Complete SMS role declarations are structural inventory, not a score-based
// keyword candidate. Keep this detector's full contract in ordinary reports
// without assigning a risk score. Other low-score observations still use the
// configured threshold, and strict mode remains restricted to confirmed risks.
func isStructuralSMSRoleObservation(match *types.Match) bool {
	if match == nil || match.Category != types.CategoryManifestCapability || match.IsCritical || match.Score != 0 || match.Severity != types.SeverityInfo ||
		match.EvidenceType != "manifest_sms_role_contract" || match.Metadata["rule_id"] != "manifest.default_sms_app_role" || match.Metadata["finding_kind"] != "inventory" ||
		match.Metadata["role"] != "android.app.role.SMS" || match.Metadata["grant_status"] != "not_established" {
		return false
	}
	switch match.Metadata["eligibility_status"] {
	case "enabled_manifest_contract":
	case "requires_component_enablement":
		if strings.TrimSpace(match.Metadata["disabled_components"]) == "" {
			return false
		}
	default:
		return false
	}
	contract := strings.Split(match.Metadata["component_contract"], "\n")
	required := []string{
		"SENDTO (sms, smsto, mms, mmsto): ",
		"SMS_DELIVER / BROADCAST_SMS: ",
		"WAP_PUSH_DELIVER / BROADCAST_WAP_PUSH: ",
		"RESPOND_VIA_MESSAGE / SEND_RESPOND_VIA_MESSAGE: ",
	}
	if len(contract) < len(required) {
		return false
	}
	for i, prefix := range required {
		component, ok := strings.CutPrefix(contract[i], prefix)
		if !ok || strings.TrimSpace(component) == "" {
			return false
		}
	}
	return true
}
