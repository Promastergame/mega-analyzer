package main

import (
	"path/filepath"
	"strings"

	"mega-analyzer/pkg/internal/nsc"
	"mega-analyzer/pkg/internal/types"
)

// nativeNSCCoversIssue avoids projecting an audit issue into the combined
// findings a second time. The standalone audit keeps all of its issues. A
// native finding in another policy, or a different domain scope of the same
// policy, does not establish coverage.
func nativeNSCCoversIssue(result *types.AnalysisResult, target string, report *nsc.Report, issue nsc.Issue) bool {
	if result == nil || report == nil {
		return false
	}
	var rule string
	var scopes []string
	switch issue.ID {
	case "nsc_base_user_trust_anchors":
		rule, scopes = "android.network_security.user_ca_trust", []string{"base-config"}
	case "nsc_base_cleartext_permitted":
		rule, scopes = "android.network_security.cleartext_permitted", []string{"base-config"}
	case "nsc_domain_user_trust", "nsc_domain_cleartext_permitted":
		rule = "android.network_security.user_ca_trust"
		if issue.ID == "nsc_domain_cleartext_permitted" {
			rule = "android.network_security.cleartext_permitted"
		}
		for _, host := range strings.Split(issue.Domain, ",") {
			host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
			if host != "" {
				scopes = append(scopes, "domain "+host)
			}
		}
	case "nsc_debug_overrides_user_trust":
		rule, scopes = "android.network_security.user_ca_trust", []string{"debug-overrides (android:debuggable=true)"}
	default:
		return false
	}
	source := nscPolicySource(target, report.Source)
	if source == "" || len(scopes) == 0 {
		return false
	}
	covered := make(map[string]bool, len(scopes))
	for _, file := range result.Files {
		if file == nil {
			continue
		}
		for _, match := range file.Matches {
			if match.Metadata["rule_id"] != rule {
				continue
			}
			for _, evidence := range match.Evidence {
				if evidence.Type != "android_network_security_policy" || nscPolicySource(target, evidence.Location.File) != source {
					continue
				}
				for _, scope := range scopes {
					if strings.HasPrefix(evidence.Snippet, scope+": ") {
						covered[scope] = true
					}
				}
			}
		}
	}
	for _, scope := range scopes {
		if !covered[scope] {
			return false
		}
	}
	return true
}

func nscPolicySource(target, source string) string {
	if source == "" {
		return ""
	}
	source = filepath.Clean(source)
	if filepath.IsAbs(source) {
		relative, err := filepath.Rel(target, source)
		if err != nil || filepath.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return ""
		}
		source = relative
	}
	if source == "." || source == ".." || strings.HasPrefix(source, ".."+string(filepath.Separator)) {
		return ""
	}
	return filepath.ToSlash(source)
}
