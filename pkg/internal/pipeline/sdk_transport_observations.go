package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Generic socket conditions describe Firebase's bundled transport, not a
// separate RAT implementation. Preserve the original rule in diagnostics,
// without presenting its SDK implementation as application threat evidence.
func normalizeSDKTransportRules(result *types.AnalysisResult) {
	for i := range result.RuleMatches {
		match := &result.RuleMatches[i]
		rule := firstNonEmpty(match.Metadata["rule_id"], match.Pattern)
		if rule != "c2_websocket" && rule != "rat_reverse_connection" {
			continue
		}
		if match.Metadata["finding_kind"] == "vulnerability" || match.Metadata["finding_kind"] == "malware" {
			continue
		}
		path := strings.ToLower(filter.CanonicalSmaliPath(match.File))
		if !strings.HasPrefix(path, "smali/com/google/firebase/database/connection/") &&
			!strings.HasPrefix(path, "smali/com/google/firebase/database/tubesock/") {
			continue
		}
		meta := make(map[string]string, len(match.Metadata)+3)
		for key, value := range match.Metadata {
			meta[key] = value
		}
		meta["original_rule_id"] = rule
		meta["rule_id"] = "sdk.firebase_transport"
		meta["finding_kind"], meta["severity"], meta["score"] = "inventory", "info", "0"
		meta["title"], meta["rule_name"] = "Firebase SDK socket transport", "Firebase SDK socket transport"
		meta["filter_reason"] = "Generic socket API conditions in the bundled Firebase Realtime Database transport"
		match.Metadata = meta
		match.Category, match.Severity, match.Score, match.IsCritical = types.CategoryNetwork, types.SeverityInfo, 0, false
		match.Explanation = &finding.Explanation{Status: "observation", Summary: meta["filter_reason"],
			Limitations: []string{"Firebase's transport APIs alone do not identify a custom remote-control client. App call sites, tenant endpoints and independent dangerous operations remain separate evidence."}}
	}
}
