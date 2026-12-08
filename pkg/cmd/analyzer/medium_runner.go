package main

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/certaudit"
	"mega-analyzer/pkg/internal/cicdaudit"
	"mega-analyzer/pkg/internal/cloudaudit"
	"mega-analyzer/pkg/internal/insights"
	"mega-analyzer/pkg/internal/malwarecheck"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/niap"
	"mega-analyzer/pkg/internal/permissionmap"
	"mega-analyzer/pkg/internal/playstore"
	"mega-analyzer/pkg/internal/sbom"
	"mega-analyzer/pkg/internal/supplychain"
	"mega-analyzer/pkg/internal/types"
)

// runMediumModules runs the MobSF-inspired medium-priority sidecar
// analyzers when their corresponding CLI flags are enabled.
func (a *App) runMediumModules(result *types.AnalysisResult, target, outputDir, originalAPKPath string) {
	if a == nil || a.opts == nil || result == nil {
		return
	}
	if !a.opts.EnableMediumAll &&
		!a.opts.EnablePlayStore &&
		!a.opts.EnableSBOM &&
		!a.opts.EnablePermMap &&
		!a.opts.EnableCertAudit &&
		!a.opts.EnableMalwareDomains &&
		!a.opts.EnableNIAP {
		return
	}

	mediumDir := filepath.Join(outputDir, "medium")
	if err := os.MkdirAll(mediumDir, 0755); err != nil {
		// Without the output dir the sidecar modules can't persist their
		// artifacts; skip them instead of failing every write below.
		return
	}

	// 1. Play Store Metadata
	if a.opts.EnableMediumAll || a.opts.EnablePlayStore {
		pkg := result.AppPackage
		rep := playstore.Analyze(pkg)
		_ = insights.WriteJSON(filepath.Join(mediumDir, "playstore.json"), rep)
		_ = insights.WriteText(filepath.Join(mediumDir, "PLAYSTORE.md"), rep.RenderMarkdown())
		if rep.Metadata != nil && !rep.Metadata.Found {
			result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
				Path:     "medium/PLAYSTORE.md",
				Severity: types.SeverityInfo,
				Reason:   fmt.Sprintf("Play Store: %s — %s", rep.Verdict, rep.Metadata.Error),
			})
		} else if rep.Metadata != nil {
			result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
				Path:     "medium/PLAYSTORE.md",
				Severity: types.SeverityInfo,
				Reason:   fmt.Sprintf("Play Store: %s (%s, rating %.1f)", rep.Metadata.Name, rep.Metadata.Developer, rep.Metadata.Rating),
			})
		}
		a.output.Success("Play Store metadata: %s", rep.Verdict)
	}

	// 2. SBOM Extraction
	if a.opts.EnableMediumAll || a.opts.EnableSBOM {
		rep, err := sbom.Extract(target)
		if err == nil {
			rep.Target = sidecarTarget(target, originalAPKPath, result.AppPackage)
			_ = insights.WriteJSON(filepath.Join(mediumDir, "sbom.json"), rep)
			_ = insights.WriteText(filepath.Join(mediumDir, "SBOM.md"), rep.RenderMarkdown())
			if cdx, cdxErr := sbom.ExportCycloneDX(rep); cdxErr == nil {
				_ = insights.WriteText(filepath.Join(mediumDir, "sbom.cdx.json"), string(cdx))
			}
			if len(rep.Deps) > 0 {
				var examples []string
				for i, dep := range rep.Deps {
					if i >= 3 {
						break
					}
					examples = append(examples, dep.Raw)
				}
				result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
					Path: "medium/SBOM.md", Title: "Dependency inventory", Severity: types.SeverityInfo,
					Reason:  fmt.Sprintf("SBOM inventory: %d dependencies identified. Complete coordinates are listed in medium/SBOM.md.", rep.Count),
					Payload: strings.Join(examples, "\n"),
				})
			}
			if rep.RejectedMetadata > 0 {
				result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
					Path: "medium/SBOM.md", Title: "Invalid dependency metadata rejected", Severity: types.SeverityMedium,
					Reason:  fmt.Sprintf("[SPOOFED_SBOM_METADATA] Rejected %d binary, malformed or oversized dependency metadata files. They were excluded from the dependency inventory.", rep.RejectedMetadata),
					Payload: strings.Join(rep.RejectedMetadataNames, "\n"),
				})
			}
			// Known-set PURL verdict (opt-in -known-set): bad = critical typed
			// finding (CI-gated), good = info note. Append-only.
			a.applyKnownSetSBOM(result, rep.Deps)
			a.output.Success("SBOM: %d dependencies extracted", rep.Count)
		}
	}

	// 2b. Modern CI/CD, Cloud/GitOps and React Server Components audits.
	// These are local, read-only analyzers and only run as part of -medium-all.
	if a.opts.EnableMediumAll {
		if rep, err := cicdaudit.Analyze(target); err == nil {
			rep.Target = sidecarTarget(target, originalAPKPath, result.AppPackage)
			_ = insights.WriteJSON(filepath.Join(mediumDir, "cicd_audit.json"), rep)
			_ = insights.WriteText(filepath.Join(mediumDir, "CICD_AUDIT.md"), cicdaudit.RenderMarkdown(rep))
			for _, issue := range rep.Issues {
				result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
					Path: "medium/CICD_AUDIT.md", Severity: modernAuditSeverity(string(issue.Severity)),
					Reason: fmt.Sprintf("%s: %s (%s:%d)", issue.ID, issue.Title, issue.File, issue.Line),
				})
			}
			a.output.Success("CI/CD audit: %d high-signal finding(s)", len(rep.Issues))
		}
		if rep, err := cloudaudit.Analyze(target); err == nil {
			rep.Target = sidecarTarget(target, originalAPKPath, result.AppPackage)
			_ = insights.WriteJSON(filepath.Join(mediumDir, "cloud_audit.json"), rep)
			_ = insights.WriteText(filepath.Join(mediumDir, "CLOUD_AUDIT.md"), cloudaudit.RenderMarkdown(rep))
			for _, issue := range rep.Issues {
				result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
					Path: "medium/CLOUD_AUDIT.md", Severity: modernAuditSeverity(string(issue.Severity)),
					Reason: fmt.Sprintf("%s: %s (%s:%d)", issue.ID, issue.Title, issue.File, issue.Line),
				})
			}
			a.output.Success("Cloud/GitOps audit: %d high-signal finding(s)", len(rep.Issues))
		}
		if findings, err := supplychain.DetectReactServerComponents(target); err == nil {
			for _, finding := range findings {
				result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
					Path: finding.File, Severity: types.SeverityCritical,
					Reason: fmt.Sprintf("%s: %s %s — %s", finding.ID, finding.Package, finding.Version, finding.Description),
				})
			}
			if len(findings) > 0 {
				a.output.Success("React2Shell audit: %d vulnerable dependency finding(s)", len(findings))
			}
		}
	}

	// 3. Permission-to-Code Mapping
	if a.opts.EnableMediumAll || a.opts.EnablePermMap {
		declared := extractPermissions(result)
		rep, err := permissionmap.Analyze(target, declared)
		if err == nil {
			rep.Target = sidecarTarget(target, originalAPKPath, result.AppPackage)
			_ = insights.WriteJSON(filepath.Join(mediumDir, "permission_map.json"), rep)
			_ = insights.WriteText(filepath.Join(mediumDir, "PERMISSION_MAP.md"), rep.RenderMarkdown())
			for _, p := range rep.Permissions {
				if p.Status == permissionmap.StatusUnused {
					result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
						Path:     "medium/PERMISSION_MAP.md",
						Severity: types.SeverityLow,
						Stages:   []string{"inventory"},
						Reason:   fmt.Sprintf("Dead permission: %s", p.Permission),
					})
				}
			}
			a.output.Success("Permission map: %d used / %d unused", rep.UsedCount, rep.UnusedCount)
		}
	}

	// 4. Certificate Deep Analysis
	if (a.opts.EnableMediumAll || a.opts.EnableCertAudit) && originalAPKPath != "" && isAPK(originalAPKPath) {
		rep, err := certaudit.AnalyzeAPK(originalAPKPath)
		if err == nil {
			rep.Target = sidecarTarget(target, originalAPKPath, result.AppPackage)
			_ = insights.WriteJSON(filepath.Join(mediumDir, "cert_audit.json"), rep)
			_ = insights.WriteText(filepath.Join(mediumDir, "CERT_AUDIT.md"), rep.RenderMarkdown())
			for _, c := range rep.Certs {
				if c.Expired {
					result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
						Path:     "medium/CERT_AUDIT.md",
						Severity: types.SeverityHigh,
						Reason:   fmt.Sprintf("Expired certificate: %s", c.Subject),
					})
				}
				if c.IsDebug {
					result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
						Path:     "medium/CERT_AUDIT.md",
						Severity: types.SeverityHigh,
						Reason:   fmt.Sprintf("Debug certificate: %s", c.Subject),
					})
				}
			}
			a.output.Success("Certificate audit: %d certs, verdict %s", len(rep.Certs), rep.Verdict)
		}
	}

	// 5. Malware Domain Check
	if a.opts.EnableMediumAll || a.opts.EnableMalwareDomains {
		urls := extractURLs(result)
		rep, err := malwarecheck.Analyze(urls, "")
		if err == nil {
			_ = insights.WriteJSON(filepath.Join(mediumDir, "malware_domains.json"), rep)
			_ = insights.WriteText(filepath.Join(mediumDir, "MALWARE_DOMAINS.md"), rep.RenderMarkdown())
			for _, f := range rep.Findings {
				result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
					Path:     "medium/MALWARE_DOMAINS.md",
					Severity: types.SeverityHigh,
					Reason:   fmt.Sprintf("Malware domain: %s (%s)", f.Domain, f.List),
				})
			}
			a.output.Success("Malware domains: %d hits", rep.Hits)
		}
	}

	// 7. NIAP Compliance
	if a.opts.EnableMediumAll || a.opts.EnableNIAP {
		rep, err := niap.Analyze(target)
		if err == nil {
			rep.Target = sidecarTarget(target, originalAPKPath, result.AppPackage)
			_ = insights.WriteJSON(filepath.Join(mediumDir, "niap.json"), rep)
			_ = insights.WriteText(filepath.Join(mediumDir, "NIAP.md"), rep.RenderMarkdown())
			for _, m := range rep.Matches {
				sev, reason, ok := niapFinding(m)
				if !ok {
					continue
				}
				for _, location := range m.Locations {
					result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
						Path:     location.File,
						Severity: sev,
						Reason:   fmt.Sprintf("%s (%s:%d; method %s)", reason, location.File, location.Line, location.Method),
						Payload:  location.Snippet,
						Stages:   []string{"module: niap", "sidecar: medium/NIAP.md"},
					})
				}
			}
			a.output.Success("NIAP: %d passed, %d failed (%s)", rep.Passed, rep.Failed, rep.Verdict)
		}
	}
}

// niapFinding exports observed negative controls only. Compliance gaps and
// manual checklist items stay in the NIAP sidecar, without becoming findings.
func niapFinding(m niap.Match) (types.Severity, string, bool) {
	if m.Status != niap.StatusFailed || !m.Matched || len(m.Locations) == 0 {
		return 0, "", false
	}
	sev := types.SeverityMedium
	if strings.HasSuffix(m.RuleID, "-tls-bypass") || strings.HasSuffix(m.RuleID, "-plaintext-secrets") {
		sev = types.SeverityHigh
	}
	return sev, fmt.Sprintf("NIAP %s: %s; evidence: %s", m.RuleID, m.Message, m.Evidence), true
}

func modernAuditSeverity(value string) types.Severity {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return types.SeverityCritical
	case "high":
		return types.SeverityHigh
	case "medium":
		return types.SeverityMedium
	case "low":
		return types.SeverityLow
	default:
		return types.SeverityInfo
	}
}

// isAPK reports whether target looks like an APK file.
func isAPK(target string) bool {
	return filepath.Ext(target) == ".apk"
}

// extractPackageNameFromTarget tries to infer package name from path (last dir component).
func extractPackageNameFromTarget(target string) string {
	base := filepath.Base(target)
	if ext := filepath.Ext(base); ext != "" {
		base = base[:len(base)-len(ext)]
	}
	return base
}

// extractPermissions attempts to infer declared permissions from the analysis result.
func extractPermissions(result *types.AnalysisResult) []string {
	if result == nil {
		return nil
	}
	seen := make(map[string]struct{})
	for _, file := range result.Files {
		if file == nil {
			continue
		}
		if file.XMLData != nil {
			for _, permission := range file.XMLData.Permissions {
				permission = strings.TrimSpace(permission)
				if permission != "" {
					seen[permission] = struct{}{}
				}
			}
		}
		for _, match := range file.Matches {
			if match.Category != types.CategoryManifestPermission {
				continue
			}
			permission := strings.TrimSpace(match.Pattern)
			if permission != "" {
				seen[permission] = struct{}{}
			}
		}
	}
	permissions := make([]string, 0, len(seen))
	for permission := range seen {
		permissions = append(permissions, permission)
	}
	sort.Strings(permissions)
	return permissions
}

// extractURLs pulls candidate URLs from the analysis result.
func extractURLs(result *types.AnalysisResult) []string {
	if result == nil {
		return nil
	}
	seen := make(map[string]struct{})
	addCandidate := func(candidate string) {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || strings.Contains(candidate, "...") {
			return
		}
		parsed, err := url.Parse(candidate)
		isURL := err == nil && parsed.Scheme != "" && parsed.Hostname() != ""
		host := candidate
		if bareHost, _, splitErr := net.SplitHostPort(candidate); splitErr == nil {
			host = bareHost
		}
		if !isURL && net.ParseIP(host) == nil && !networkrefs.IsRecoveredHostname(host) {
			return
		}
		seen[candidate] = struct{}{}
	}
	for _, file := range result.Files {
		if file == nil {
			continue
		}
		for _, match := range file.Matches {
			if match.Category != types.CategoryNetworkEndpoint && match.Category != types.CategorySuspiciousURL && match.Category != types.CategoryHardcodedIP && match.Category != types.CategoryCleartextTraffic {
				continue
			}
			addCandidate(match.Pattern)
			addCandidate(match.Text)
		}
		for _, artifact := range file.RecoveredArtifacts {
			switch artifact.Kind {
			case "url", "domain", "ip_address":
				addCandidate(artifact.Preview)
			}
		}
	}
	urls := make([]string, 0, len(seen))
	for candidate := range seen {
		urls = append(urls, candidate)
	}
	sort.Strings(urls)
	return urls
}
