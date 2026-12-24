package pipeline

import (
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/dataflow"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/piracy"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

const (
	archiveMalformedZIP64RecoveryRule = "archive.malformed_zip64_extra_recovered"
	archiveEmptyZIP64RecoveryRule     = "archive.empty_zip64_entries_recovered"
)

func (p *Pipeline) buildTypedFindings() {
	if p.result == nil {
		return
	}
	aggregatePostQuantumCryptoObservations(p.result)
	normalizeRuntimeLoadingMatches(p.result)
	filterLocaleRuleObservations(p.result)
	normalizeSDKTransportRules(p.result)
	removeRedundantNativeURLArtifacts(p.result)
	filterVendoredSigningLibraryNoise(p.result)
	privilegedOperations := p.privilegedOperationFindings()
	paths := make([]string, 0, len(p.result.Files))
	for path := range p.result.Files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	services := newAndroidServiceContext(p.result)

	items := make([]finding.Finding, 0, p.result.Stats.TotalMatches+len(p.result.RuleMatches))
	for _, path := range paths {
		file := p.result.Files[path]
		if file == nil {
			continue
		}
		for i := range file.Matches {
			if file.Matches[i].Metadata["synthetic_dataflow"] == "true" {
				// Projected into hotspots/heatmap only; the data-flow
				// converter already emitted the typed finding for this sink.
				continue
			}
			// Vendored library code inside recovered containers (and any
			// classified library file) produces only category noise: piracy
			// LOCK_MODE_UNLOCKED on DrawerLayout, root "isRooted" on
			// kotlin.io.File, fingerprint maps on ContextCompat. Rule combos
			// keep their annotated library path; legacy category matches are
			// not findings of the analyzed app.
			if file.IsLibrary && !file.IsAppCode && file.Matches[i].Metadata["finding_kind"] != "vulnerability" && file.Matches[i].Metadata["finding_kind"] != "malware" {
				continue
			}
			item := typedFindingFromMatch(file.Matches[i], file.Hash)
			if file.SmaliClass != nil {
				services.annotate(&item, file.SmaliClass.Name)
			}
			items = append(items, item)
		}
	}
	for i := range p.result.RuleMatches {
		match := p.result.RuleMatches[i]
		item := typedFindingFromMatch(match, "")
		class := match.ClassName
		if class == "" {
			class = services.byFile[filepath.Clean(match.File)]
		}
		services.annotate(&item, class)
		items = append(items, item)
	}
	if observation := systemNamespaceObservation(p.result); observation != nil {
		items = append(items, *observation)
	}
	if observation := dexNativeCoverage(p.result); observation != nil {
		items = append(items, *observation)
	}
	items = append(items, apkSigningFindings(p.result)...)
	items = append(items, nativeJNIPackageMismatchFindings(p.result)...)
	items = append(items, brandDomainFindings(p.result)...)
	items = append(items, apkArchiveObservations(p.result)...)
	items = append(items, resourceSocialEngineeringFindings(p.result)...)
	items = append(items, apkAssetEntropyFindings(p.result)...)
	items = append(items, renPyAssetArchiveFindings(p.result)...)
	items = append(items, axmlChunkBombFindings(p.result)...)
	items = append(items, phantomComponentFindings(p.result)...)
	items = append(items, vpnBlackholeFinding(p.result)...)
	items = append(items, fakePlayLureFinding(p.result)...)
	items = append(items, onDeviceResigningFindings(p.result)...)
	items = append(items, packedStubIndicators(p.result)...)
	items = append(items, recoveredEndpointFindings(p.result)...)
	items = append(items, bankUPICardPhishingFindings(p.result)...)
	items = append(items, telegramBotC2Findings(p.result)...)
	items = append(items, androidBankingBehaviorFindings(p.result)...)
	items = append(items, androidControlTechniqueFindings(p.result)...)
	items = append(items, privilegedOperations...)
	// Deduplicate only archive flows covered by an actionable zip-slip finding
	// in the same method; other paths in the file remain independent evidence.
	gnnBenign := gnnBenignMethodDiagnostics(p.result.GNNDiagnostics)
	for _, flow := range dedupeDataflows(p.result.DataFlows) {
		if p.zipSlipCoversDataFlow(flow) {
			continue
		}
		item := typedFindingFromDataFlow(flow, gnnBenign)
		items = append(items, item)
	}
	for _, artifact := range coalesceZIP64RecoveryArtifacts(p.result.ArtifactFindings) {
		items = append(items, typedFindingFromArtifact(artifact))
	}
	items = append(items, opaquePayloadClusterFindings(p.result, items)...)

	items = append(items, devicePostCandidates(p.result)...)
	items = append(items, shortNameObservations(p.result)...)
	linkSMSRequestEvidence(items)
	enrichRuntimePayloadEvidence(p.result, items)
	items = normalizeBehaviorObservations(items)
	items = normalizeRootProfilingFindings(p.result, items)
	if profiles := correlateAPKStaticProfiles(p.result, items); len(profiles) != 0 {
		items = finding.Dedupe(append(items, profiles...))
	}
	if installer := encryptedAssetInstallerFinding(p.result, items); installer != nil {
		escalateEncryptedDropper(installer, items)
		items = append(items, *installer)
	}
	items = dedupeManifestCleartext(items)
	items = dedupeAllowBackup(items)
	items = dedupeLegacyNetworkCallSites(items)
	downgradeTamperedPackerIndicator(p.result)
	p.result.Findings = finding.GroupNativeABI(items)
	if p.result.StaticReachability == nil {
		p.result.StaticReachability = buildManifestReachability(p.result, p.androidCodeIndex)
	}
	annotateReachability(p.result)
	p.result.FindingsByKind = make(map[finding.Kind]int, 4)
	for _, item := range p.result.Findings {
		p.result.FindingsByKind[item.Kind]++
	}
	p.result.RiskProfile = rating.ComputeResultProfile(p.result)
	alignArtifactSeverities(p.result)
	// buildManifestReachability above has consumed the auxiliary class index.
	// It can contain files omitted from the public result, so retaining it only
	// prolongs the lifetime of a second copy of the class metadata.
	p.androidCodeIndex = nil
}

// alignArtifactSeverities rewrites each raw artifact severity to the
// severity its typed finding was assessed at. The Binary analysis section
// renders artifacts verbatim; without this, a finding demoted to INFO
// inventory in Finding details (e.g. LVL license bypass, engine-library
// string hits) keeps its raw CRITICAL/MEDIUM badge there.
func alignArtifactSeverities(result *types.AnalysisResult) {
	if result == nil {
		return
	}
	for i := range result.ArtifactFindings {
		item := typedFindingFromArtifact(result.ArtifactFindings[i])
		result.ArtifactFindings[i].Severity = types.ParseSeverity(item.Severity)
	}
}

// dedupeManifestCleartext drops the legacy INFO review candidates that
// duplicate the manifest-audit cleartext finding. The audit flags
// android:usesCleartextTraffic as an actionable finding ([app_cleartext_traffic]);
// the generic matchers then retain the same attribute again as "Cleartext
// Traffic review candidate" / "Cleartext traffic allowed" — the same fact at
// lower precision. When the audit module did not run, the legacy observations
// are the only signal and are kept unchanged.
func dedupeManifestCleartext(items []finding.Finding) []finding.Finding {
	audited := false
	for i := range items {
		if items[i].RuleID == "manifestaudit.app_cleartext_traffic" {
			audited = true
			break
		}
	}
	if !audited {
		return items
	}
	kept := make([]finding.Finding, 0, len(items))
	for _, item := range items {
		if item.Kind == finding.KindInventory && strings.HasPrefix(item.RuleID, "legacy.") &&
			strings.Contains(strings.ToLower(item.Title), "cleartext") {
			continue
		}
		kept = append(kept, item)
	}
	return kept
}

// dedupeAllowBackup drops the lower-precision inventory echoes of the
// manifest-audit allowBackup finding. The audit reports it once as
// [app_allow_backup]; the generic matchers then retained the same
// allowBackup="true" attribute twice more ("Application allows backup",
// "Application backup enabled") — three findings for one declaration.
// When the audit module did not run, the generic observations stay.
func dedupeAllowBackup(items []finding.Finding) []finding.Finding {
	audited := false
	for i := range items {
		if items[i].RuleID == "manifestaudit.app_allow_backup" {
			audited = true
			break
		}
	}
	if !audited {
		return items
	}
	kept := make([]finding.Finding, 0, len(items))
	for _, item := range items {
		if item.Kind == finding.KindInventory && item.RuleID != "manifestaudit.app_allow_backup" &&
			strings.Contains(strings.ToLower(item.Title), "backup") {
			continue
		}
		kept = append(kept, item)
	}
	return kept
}

// RefreshTypedFindings includes late sidecars without losing evidence attached
// directly by another engine. Repeated exports must not inflate occurrences.
func RefreshTypedFindings(result *types.AnalysisResult) {
	if result == nil {
		return
	}
	normalizeArtifactPaths(result)
	existing := result.Findings
	p := &Pipeline{result: result}
	p.buildTypedFindings()
	// Late sidecar artifacts (e.g. sastrules LVL bypass) land after the
	// pipeline finalize that first built the Piracy verdict; rebuild it so
	// their evidence is not stranded outside Piracy indicators.
	p.buildPiracyAnalysis()
	existing = normalizeBehaviorObservations(existing)
	existing = normalizeRootProfilingFindings(result, existing)
	observations := make(map[string]finding.Finding)
	for _, f := range result.Findings {
		if f.Kind == finding.KindInventory {
			observations[f.RuleID+"\x00"+f.Fingerprint] = f
		}
	}
	// Late evidence may enrich an observation, but a stale export's severity
	// must not undo the current converter's assessment of the same finding.
	existing = append([]finding.Finding(nil), existing...)
	for i := range existing {
		if observation, ok := observations[existing[i].RuleID+"\x00"+existing[i].Fingerprint]; ok {
			existing[i].Severity = observation.Severity
			existing[i].Kind = observation.Kind
			existing[i].CWE, existing[i].MASVS = nil, nil
			existing[i].Explanation = observation.Explanation
		}
	}
	counts := make(map[string]int)
	for _, f := range append(append([]finding.Finding(nil), existing...), result.Findings...) {
		key := f.RuleID + "\x00" + f.Fingerprint
		if f.Occurrences > counts[key] {
			counts[key] = f.Occurrences
		}
	}
	// The merge concatenates two independently built lists; a dedup that
	// ran inside one pass (e.g. the allowBackup echoes that predate the
	// audit sidecar) must be re-applied to the joined result, or the stale
	// pass re-introduces what the fresh pass dropped.
	result.Findings = dedupeAllowBackup(dedupeManifestCleartext(
		normalizeBehaviorObservations(append(result.Findings, existing...))))
	// The refresh merge re-adds pre-rebuild findings attached directly by
	// other engines — including the legacy cleartext observations the rebuild
	// just deduplicated against the manifest-audit finding. Re-apply the
	// dedup and the tampered-packer downgrade so neither resurfaces after a
	// refresh. The fingerprint dedupe also collapses findings the rebuild
	// reproduced while the merge retained the previous copy.
	result.Findings = dedupeManifestCleartext(result.Findings)
	downgradeTamperedPackerIndicator(result)
	// The first pass may classify the Pairip bytecode cluster as an opaque
	// payload-sharding dropper before the native Pairip library artifact is
	// attached; the refresh pass reclassifies it as protection inventory.
	// The reclassification supersedes the stale cluster verdict.
	result.Findings = suppressSupersededOpaqueCluster(result.Findings)
	result.Findings = finding.Dedupe(result.Findings)
	annotateReachability(result)
	result.FindingsByKind = make(map[finding.Kind]int)
	for i := range result.Findings {
		f := &result.Findings[i]
		f.Occurrences = counts[f.RuleID+"\x00"+f.Fingerprint]
		result.FindingsByKind[f.Kind]++
	}
	result.RiskProfile = rating.ComputeResultProfile(result)
	prioritizeCanonicalHotspots(result)
}

func suppressSupersededOpaqueCluster(items []finding.Finding) []finding.Finding {
	hasPairIP := false
	for _, item := range items {
		if item.RuleID == "android.asset.pairip_cluster" {
			hasPairIP = true
			break
		}
	}
	if !hasPairIP {
		return items
	}
	kept := items[:0]
	for _, item := range items {
		if item.RuleID != "android.asset.opaque_cluster" {
			kept = append(kept, item)
		}
	}
	return kept
}

// buildPiracyAnalysis reconstructs the typed piracy result after parallel file
// processing. The file detector transports the original evidence in Match
// metadata, so reports and scoring retain confidence, source, domain and risk
// semantics instead of relying on a lossy generic-Match fallback.
func (p *Pipeline) buildPiracyAnalysis() {
	if p == nil || p.result == nil {
		return
	}

	findings := make([]piracy.Finding, 0)
	reportFindings := make([]types.PiracyFinding, 0)
	sites := make(map[string]struct{})

	paths := make([]string, 0, len(p.result.Files))
	for path := range p.result.Files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		analysis := p.result.Files[path]
		if analysis == nil {
			continue
		}
		for _, match := range analysis.Matches {
			info := types.GetCategoryInfo(match.Category)
			if info.Group != types.GroupPiracy {
				continue
			}

			meta := match.Metadata
			confidence := match.Scored.Confidence
			if confidence <= 0 {
				confidence = 0.5
			}
			typ := "match"
			source := "pipeline"
			siteName, siteDomain := "", ""
			strength := piracy.SignalStrength("")
			weight := 1.0
			var riskTags []string
			if meta != nil {
				if value := meta[piracyMetaType]; value != "" {
					typ = value
				}
				if value := meta[piracyMetaSource]; value != "" {
					source = value
				}
				siteName = meta[piracyMetaSiteName]
				siteDomain = meta[piracyMetaSiteDomain]
				strength = piracy.SignalStrength(meta[piracyMetaStrength])
				if value := meta[piracyMetaWeight]; value != "" {
					if parsed, err := strconv.ParseFloat(value, 64); err == nil && parsed > 0 {
						weight = parsed
					}
				}
				if tags := strings.Trim(meta[piracyMetaRiskTags], ", "); tags != "" {
					riskTags = strings.Split(tags, ",")
				}
			}

			pattern := firstNonEmpty(match.Pattern, match.Text)
			description := strings.TrimPrefix(match.Context, "Piracy: ")
			findings = append(findings, piracy.Finding{
				Type: typ, Source: source, Pattern: pattern,
				Location: match.File, Line: match.Line, Confidence: confidence, Weight: weight,
				Strength: strength, Description: description, RiskTags: riskTags,
				SiteName: siteName, SiteDomain: siteDomain,
			})
			reportFindings = append(reportFindings, types.PiracyFinding{
				SourceLocation: types.SourceLocation{File: match.File, Line: match.Line},
				Type:           typ, Source: source, Pattern: pattern, Confidence: confidence,
				Description: description, SiteName: siteName, SiteDomain: siteDomain,
			})
			// Mirror piracy.trackSite: root-tool references (Magisk)
			// are root-check evidence, not distribution sites, even
			// when a pipeline match carries the site name metadata.
			if siteName != "" && !strings.EqualFold(strings.TrimSpace(siteName), "magisk") {
				sites[siteName] = struct{}{}
			}
		}
	}

	// Sidecar and signing evidence the per-file piracy detector cannot see:
	// a neutralized Google LVL license check (sastrules artifact) is direct
	// proof of a cracked paid app, and a signing certificate naming a known
	// warez distributor (CN=5play.ru) attributes the repack. Without this
	// link both stay stranded outside the Piracy verdict.
	for _, artifact := range p.result.ArtifactFindings {
		// No severity gate: the bracket is emitted only by the CRITICAL
		// dex_lvl_license_bypass sastrules rule, and artifact severities
		// are later aligned to the typed inventory assessment (INFO),
		// which must not hide the evidence from this verdict on refresh.
		if !strings.HasPrefix(artifact.Reason, "[dex_lvl_license_bypass]") {
			continue
		}
		description := strings.TrimSpace(strings.TrimPrefix(artifact.Reason, "[dex_lvl_license_bypass]"))
		// The reason ends with "(<file>:<line>)"; the location already
		// lives in Location/Line, and the Pattern shown to users should be
		// the crack description, not the smali path.
		if idx := strings.LastIndex(description, " ("); idx > 0 && strings.HasSuffix(description, ")") {
			description = strings.TrimSpace(description[:idx])
		}
		source := "sast_rules:dex_lvl_license_bypass"
		findings = append(findings, piracy.Finding{
			Type: "crack", Source: source, Pattern: description,
			Location: artifact.Path, Line: artifact.Line, Confidence: 0.95, Weight: 1.0,
			Strength: piracy.StrengthCritical, Description: description,
		})
		reportFindings = append(reportFindings, types.PiracyFinding{
			SourceLocation: types.SourceLocation{File: artifact.Path, Line: artifact.Line},
			Type:           "crack", Source: source, Pattern: description, Confidence: 0.95,
			Description: description,
		})
	}
	if p.result.Run != nil && p.result.Run.APKSigning != nil {
		seenCertSites := make(map[string]bool)
		for _, cert := range p.result.Run.APKSigning.Certificates {
			siteName, domain, ok := certPiracySiteMatch(cert.Subject)
			if !ok || seenCertSites[domain] {
				continue
			}
			seenCertSites[domain] = true
			description := fmt.Sprintf("Signing certificate subject %q names known piracy site %s (%s); the APK was signed by that distributor", cert.Subject, siteName, domain)
			findings = append(findings, piracy.Finding{
				Type: "site", Source: "apk_signing_certificate", Pattern: domain,
				Location: "APK signing certificate", Confidence: 0.9, Weight: 1.0,
				Strength: piracy.StrengthStrong, Description: description,
				SiteName: siteName, SiteDomain: domain,
			})
			reportFindings = append(reportFindings, types.PiracyFinding{
				SourceLocation: types.SourceLocation{File: "APK signing certificate"},
				Type:           "site", Source: "apk_signing_certificate", Pattern: domain, Confidence: 0.9,
				Description: description, SiteName: siteName, SiteDomain: domain,
			})
			sites[siteName] = struct{}{}
		}
	}

	if len(findings) == 0 {
		p.result.Piracy = nil
		return
	}

	score := piracy.NewScoringEngine().CalculateScore(findings)
	p.result.Piracy = &types.PiracyAnalysis{
		Findings:   reportFindings,
		Sites:      sortedStringSet(sites),
		Confidence: score.FinalConfidence,
		Risk:       pipelineRiskLevel(score.RiskLevel),
	}
}

// certPiracySiteMatch reports whether a signing-certificate subject names
// a known piracy site (domain, pattern, or alias), using the same site
// database as the piracy detector. Subjects look like
// "CN=5play.ru,O=5play.ru".
func certPiracySiteMatch(subject string) (siteName, domain string, ok bool) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return "", "", false
	}
	detector := loadPiracyDetector()
	if detector == nil {
		return "", "", false
	}
	lower := strings.ToLower(subject)
	for _, site := range detector.GetConfig().Sites {
		for _, d := range append(append([]string(nil), site.Domains...), site.HistoricalDomains...) {
			if d != "" && strings.Contains(lower, strings.ToLower(d)) {
				return site.Name, strings.ToLower(d), true
			}
		}
		for _, pattern := range site.Patterns {
			value := strings.ToLower(pattern.Value)
			if value == "" {
				continue
			}
			matched := strings.Contains(lower, value)
			if pattern.Mode == piracy.MatchWord {
				matched = subjectHasWordToken(lower, value)
			}
			if matched {
				return site.Name, value, true
			}
		}
		for _, alias := range site.Aliases {
			if alias != "" && strings.Contains(lower, strings.ToLower(alias)) {
				return site.Name, strings.ToLower(alias), true
			}
		}
	}
	return "", "", false
}

func subjectHasWordToken(lowerSubject, token string) bool {
	for _, part := range strings.FieldsFunc(lowerSubject, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		if part == token {
			return true
		}
	}
	return false
}

func sortedStringSet(values map[string]struct{}) []string {
	if len(values) == 0 {
		return nil
	}
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func pipelineRiskLevel(level piracy.RiskLevel) types.RiskLevel {
	switch level {
	case piracy.RiskCritical:
		return types.RiskCritical
	case piracy.RiskHigh:
		return types.RiskHigh
	case piracy.RiskMedium:
		return types.RiskMedium
	case piracy.RiskLow, piracy.RiskMinimal:
		return types.RiskLow
	default:
		return types.RiskNone
	}
}

func typedFindingFromArtifact(artifact types.ArtifactFinding) finding.Finding {
	if item, ok := typedMetadataTamperingArtifact(artifact); ok {
		return item
	}
	if item, ok := typedZIP64RecoveryArtifact(artifact); ok {
		return item
	}
	if strings.HasPrefix(artifact.Reason, "[ZIP_SHADOWED_CRITICAL_ENTRIES]") || strings.HasPrefix(artifact.Reason, "[DECOY_ZIP_ENTRY]") {
		decoy := strings.HasPrefix(artifact.Reason, "[DECOY_ZIP_ENTRY]")
		code, rule, title := "[ZIP_SHADOWED_CRITICAL_ENTRIES]", "zip.shadowed_critical_entries", "Shadowed critical ZIP entries"
		kind, severity := finding.KindMalware, "high"
		if decoy {
			code, rule, title = "[DECOY_ZIP_ENTRY]", "zip.decoy_zip_entry", "ZIP parser decoy excluded"
			kind, severity = finding.KindInventory, "info"
		}
		description := strings.TrimSpace(strings.TrimPrefix(artifact.Reason, code))
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: rule, Detector: "apk_archive", Kind: kind,
			Category: string(types.CategoryAntiAnalysis), Title: title, Description: description,
			Severity: severity, Confidence: 0.95, EvidenceType: "zip_entry",
			Evidence: firstNonEmpty(artifact.Payload, description), Location: finding.Location{File: artifact.Path},
		})
		item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
			Limitations: []string{"Noncanonical critical ZIP paths indicate parser ambiguity or anti-analysis. They do not establish execution of a payload or identify a malware family."}}
		if decoy {
			item.Explanation.Status = "observation"
		}
		return item
	}
	if slices.Contains(artifact.Stages, "protection_string") {
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: "native.protection.string_reference", Detector: "sidecar", Kind: finding.KindInventory,
			Category: "artifact", Title: artifact.Reason, Description: artifact.Reason,
			Severity: "info", Confidence: 0.35, EvidenceType: "native_string", Evidence: artifact.Payload,
			Location: finding.Location{File: artifact.Path},
		})
		item.Explanation = &finding.Explanation{Status: "observation", Summary: artifact.Reason,
			Limitations: []string{"A string reference alone does not establish a function, branch or executed protection check."}}
		retainNativeArtifactEvidence(&item, artifact)
		return item
	}
	ruleID := "artifact." + strings.ToLower(artifact.Severity.String())
	if strings.HasPrefix(artifact.Reason, "[") {
		if end := strings.IndexByte(artifact.Reason, ']'); end > 1 {
			code := strings.ToLower(artifact.Reason[1:end])
			if strings.HasPrefix(code, "archive_") {
				ruleID = "archive." + strings.TrimPrefix(code, "archive_")
			} else if code == "manifest.default_sms_app_role" || code == "manifest.secret_dialer_code" {
				ruleID = code
			} else {
				ruleID = "manifestaudit." + code
			}
		}
	}
	kind := finding.KindVulnerability
	if artifact.Severity == types.SeverityInfo {
		kind = finding.KindInventory
	}
	// ZIP extraction diagnostics report coverage/corruption or anti-analysis,
	// never an exploitable vulnerability of the application itself.
	if strings.HasPrefix(ruleID, "archive.") {
		kind = finding.KindInventory
	}
	// Threat-indicator sidecars: APKiD reports packers, obfuscators and
	// anti-VM evidence, the malware-domain checker reports blacklist hits,
	// the app-label audit reports Unicode masking, and the intent-priority
	// rule flags hijack presets. These are protection / anti-analysis /
	// deception signals — not exploitable defects — so they belong to the
	// malware domain. A HIGH apkid score must not inflate the Vulnerabilities
	// score (observed: 50 → 80 on the DexGuard sample).
	if strings.HasPrefix(artifact.Reason, "Decrypted embedded payload") ||
		strings.HasPrefix(artifact.Reason, "Encrypted second-stage container recovered offline") ||
		slices.Contains(artifact.Stages, "module: apkid") ||
		strings.HasPrefix(artifact.Reason, "Malware domain: ") ||
		strings.HasPrefix(ruleID, "manifestaudit.app_label_") ||
		strings.HasPrefix(ruleID, "manifestaudit.app_high_intent_priority") ||
		// Dynamic DEX/class loading is the dropper's loading technique, not an
		// exploitable defect. As a HIGH vulnerability it held the whole
		// Vulnerabilities score at 80 on a stub-loader dropper whose only real
		// weaknesses were two MEDIUM manifest issues.
		strings.HasPrefix(ruleID, "manifestaudit.dex_dynamic_code_load") ||
		// ZIP entries flagged encrypted in the header are a payload-hiding
		// technique; checksum failures are corruption and stay informational.
		strings.HasPrefix(ruleID, "archive.resource_entries_skipped") ||
		(strings.HasPrefix(ruleID, "archive.nonresource_entries_skipped") && strings.Contains(artifact.Reason, "marked as encrypted") && !strings.Contains(artifact.Reason, "(0 marked as encrypted")) ||
		// Fake-encrypted entries recovered from the archive: the hiding
		// attempt itself is the indicator.
		strings.HasPrefix(ruleID, "archive.fake_encrypted_entry_recovered") {
		kind = finding.KindMalware
	}
	if ruleID == "archive.manifest_entry_recovered" {
		// The decoder structurally validated the manifest despite inconsistent
		// ZIP metadata. Preserve the anti-parser indicator, without claiming
		// that corruption alone proves deliberate tampering.
		kind = finding.KindMalware
	}
	if ruleID == "manifest.secret_dialer_code" {
		kind = finding.KindMalware
	}
	// Sidecar candidates and imported primitives are not verified defects.
	// Crack points describe protections, not exploitable vulnerabilities.
	if strings.HasPrefix(artifact.Reason, "Crack point [") {
		kind = finding.KindHardening
	}
	if strings.HasPrefix(artifact.Reason, "Standalone numeric string, candidate") || strings.HasPrefix(artifact.Reason, "[import]") || strings.HasPrefix(artifact.Reason, "[packing]") || strings.HasPrefix(artifact.Reason, "[anti-analysis]") || strings.HasPrefix(artifact.Reason, "[anti-emulator]") {
		kind = finding.KindInventory
	}
	for _, stage := range artifact.Stages {
		if stage == "inventory" {
			kind = finding.KindInventory
			ruleID = "bundle.inventory"
			break
		}
	}
	// Keep native IDs and assessment roles instead of a title-derived rule
	// named manifestaudit.capability.
	for _, stage := range artifact.Stages {
		if id, ok := strings.CutPrefix(stage, "native-id: "); ok && id != "" {
			ruleID = "native." + id
			if slices.Contains(artifact.Stages, "native-assessment: inventory") || slices.Contains(artifact.Stages, "native-category: import") {
				kind = finding.KindInventory
			} else if slices.Contains(artifact.Stages, "native-assessment: hardening") {
				kind = finding.KindHardening
			} else if id == "c2_rat_profile" || id == "elf_trailing_overlay" || id == "elf-parse" {
				// elf-parse reaches here only with a non-inventory
				// assessment (malformed ELF under lib/<abi>/, escalated by
				// the extractor); generic format failures stay inventory
				// via the assessment branch above.
				kind = finding.KindMalware
			} else if id == "wx-section" {
				kind = finding.KindHardening
			} else if id == "packer-pe-corroborated" && slices.Contains(artifact.Stages, "native-assessment: evasion") {
				kind = finding.KindMalware
			} else if strings.HasPrefix(id, "packer-") || id == "pe-section-entropy" || id == "pe-large-overlay" || id == "pe-rar5-overlay" || id == "extension-mismatch" {
				// A single packer marker, W+X, entropy or trailing data can
				// occur in legitimate binaries and does not corroborate evasion.
				kind = finding.KindInventory
			} else if slices.Contains(artifact.Stages, "native-category: capability") {
				kind = finding.KindInventory
				if id == "native-remote-control" {
					kind = finding.KindMalware
				}
			}
			break
		}
	}
	for _, stage := range artifact.Stages {
		if id, ok := strings.CutPrefix(stage, "apkid-id: "); ok && id != "" {
			ruleID = "apkid." + id
			break
		}
	}
	signatureTampering := ruleID == "manifestaudit.dex_signature_spoof_proxy" ||
		ruleID == "manifestaudit.dex_signature_killer_hooks" || ruleID == "manifestaudit.dex_signature_killer_creator" ||
		ruleID == "manifestaudit.dex_signature_killer_asset"
	hiddenAPIAccess := ruleID == "manifestaudit.dex_hidden_api_bypass"
	// A neutralized LVL license check is piracy evidence (fed into the
	// Piracy verdict by buildPiracyAnalysis), not an exploitable
	// vulnerability of the app - the cracker is the adversary here.
	licenseBypass := ruleID == "manifestaudit.dex_lvl_license_bypass"
	if signatureTampering || hiddenAPIAccess || licenseBypass {
		kind = finding.KindInventory
	}
	taxonomy := finding.MergeTaxonomy(finding.TaxonomyForRule(ruleID), finding.ParseReference(artifact.Reason))
	title, description := artifactDisplayText(artifact, ruleID)
	evidence := firstNonEmpty(artifact.Payload, artifact.Reason)
	const abiCopiesNote = " (same finding in other ABI copies of this library)"
	note := ""
	if strings.Contains(title, abiCopiesNote) {
		title = strings.TrimSpace(strings.ReplaceAll(title, abiCopiesNote, ""))
		note = abiCopiesNote
		evidence = firstNonEmpty(artifact.Payload, title)
	}
	severity := artifact.Severity.String()
	if kind == finding.KindInventory {
		severity = "info"
		taxonomy.CWE, taxonomy.MASVS = nil, nil
		title = strings.ReplaceAll(title, "Packed or encrypted payload", "High whole-file entropy")
		title = strings.ReplaceAll(title, "likely packed/encrypted", "compression, embedded data or packing require verification")
		title = strings.ReplaceAll(title, "Android emulator (goldfish) detection", "Goldfish string reference")
	}
	// Sidecar findings map back to the real target they examined ("target:
	// <entry>" stage): the finding location must point at classes.dex or
	// AndroidManifest.xml — not at mobsf/apkid.json, which would otherwise
	// rank the scanner's own report file in "Files to inspect".
	locationFile := artifact.Path
	for _, stage := range artifact.Stages {
		if target, ok := strings.CutPrefix(stage, "target: "); ok && strings.TrimSpace(target) != "" {
			locationFile = strings.TrimSpace(target)
			break
		}
	}
	location := finding.Location{File: locationFile, Line: max(1, artifact.Line)}
	if ruleID == "manifest.secret_dialer_code" {
		for _, ev := range artifact.Evidence {
			if ev.Type == "manifest_secret_dialer_code" && ev.Location.File != "" {
				location = ev.Location
				location.Line = max(1, location.Line)
				break
			}
		}
		taxonomy.CWE, taxonomy.MASVS = nil, nil
	}
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: ruleID, Detector: "sidecar", Kind: kind,
		Category: "artifact", Title: title, Description: firstNonEmpty(description, title+note),
		Severity: severity, Confidence: 0.8, EvidenceType: "sidecar", Evidence: evidence,
		Location: location, CWE: taxonomy.CWE, MASVS: taxonomy.MASVS,
	})
	retainNativeArtifactEvidence(&item, artifact)
	if ruleID == "native.packer-pe-corroborated" && kind == finding.KindMalware {
		item.Category = string(types.CategoryAntiAnalysis)
		item.Explanation = &finding.Explanation{Status: "heuristic", Summary: item.Description,
			Limitations: []string{"Corroborated static packing indicators do not establish execution of a payload, malicious intent, or a malware family."}}
	}
	if signatureTampering {
		item.Category = string(types.CategoryModDetection)
		item.Explanation = &finding.Explanation{Status: "observation", Summary: "Signature-verification tampering/repack tooling is present.",
			Limitations: []string{"Signature replacement can support an APK modification or license bypass. It does not, by itself, establish malware or an exploitable vulnerability."},
			NextChecks:  []string{"Review the replacement signature, native-open hook target and independently detected payload behavior."}}
	}
	if hiddenAPIAccess {
		item.Explanation = &finding.Explanation{Status: "observation", Summary: "Hidden API access/bypass primitive is present.",
			Limitations: []string{"A hidden API bypass reference alone does not establish malicious behavior or an exploitable vulnerability."},
			NextChecks:  []string{"Correlate with signature replacement or independently detected sensitive behavior."}}
	}
	if ruleID == "manifest.secret_dialer_code" {
		item.Category = string(types.CategoryManifestCapability)
		item.Explanation = &finding.Explanation{Status: "heuristic", Summary: item.Description,
			Limitations: []string{"The manifest declaration does not establish malicious intent, handler execution, runtime delivery or whether a dialer accepts this sequence."},
			NextChecks:  []string{"Inspect the receiver implementation and the actions it enables."}}
	}
	if ruleID == "archive.manifest_entry_recovered" {
		item.Category = string(types.CategoryAntiAnalysis)
		item.Explanation = &finding.Explanation{Status: "heuristic", Summary: title,
			Limitations: []string{"ZIP integrity/compression metadata disagrees with a structurally validated manifest. Deliberate anti-analysis and accidental archive damage cannot be distinguished from this evidence alone."}}
	}
	return item
}

func retainNativeArtifactEvidence(item *finding.Finding, artifact types.ArtifactFinding) {
	item.ABIs = slices.Clone(artifact.ABIs)
	if len(artifact.Evidence) > 0 {
		item.Evidence = slices.Clone(artifact.Evidence)
	}
	for _, path := range artifact.Paths {
		location := finding.Location{File: path, Line: max(1, artifact.Line)}
		if !slices.Contains(item.Locations, location) {
			item.Locations = append(item.Locations, location)
		}
	}
}

// dedupeLegacyNetworkCallSites collapses the same network-call inventory
// finding when both the line scanner and parsed-method pass reported it. A
// single smali instruction is one call site even when one copy has richer
// class/method metadata or a grouped legacy match also covers nearby sites.
func dedupeLegacyNetworkCallSites(items []finding.Finding) []finding.Finding {
	out := make([]finding.Finding, 0, len(items))
	bySite := make(map[string]int)
	for _, item := range items {
		if !strings.HasPrefix(item.RuleID, "legacy.network_call.") || len(item.Locations) == 0 {
			out = append(out, item)
			continue
		}
		locations := make([]finding.Location, 0, len(item.Locations))
		for _, loc := range item.Locations {
			if loc.Line == 0 || !strings.EqualFold(filepath.Ext(loc.File), ".smali") {
				continue
			}
			locations = append(locations, loc)
		}
		if len(locations) == 0 {
			out = append(out, item)
			continue
		}
		for _, loc := range locations {
			site := item
			site.Locations = []finding.Location{loc}
			site.Evidence = networkCallSiteEvidence(item.Evidence, loc)
			path := strings.ToLower(filepath.ToSlash(filepath.Clean(loc.File)))
			key := item.RuleID + "\x00" + path + "\x00" + fmt.Sprint(loc.Line)
			site.Fingerprint = finding.Fingerprint(item.RuleID, finding.Location{File: loc.File}, "network-call-site:"+fmt.Sprint(loc.Line))
			site.ID = site.Fingerprint
			if index, exists := bySite[key]; exists {
				previous := out[index]
				merged := finding.Dedupe([]finding.Finding{previous, site})[0]
				merged.Occurrences = max(previous.Occurrences, site.Occurrences)
				merged.Locations = []finding.Location{richerNetworkCallLocation(previous.Locations[0], loc)}
				merged.Evidence = networkCallSiteEvidence(merged.Evidence, merged.Locations[0])
				out[index] = merged
				continue
			}
			bySite[key] = len(out)
			out = append(out, site)
		}
	}
	return out
}

func richerNetworkCallLocation(a, b finding.Location) finding.Location {
	if a.Class == "" {
		a.Class = b.Class
	}
	if a.Method == "" {
		a.Method = b.Method
	}
	return a
}

func networkCallSiteEvidence(evidence []finding.Evidence, site finding.Location) []finding.Evidence {
	result := make([]finding.Evidence, 0, len(evidence))
	indices := make(map[string]int, len(evidence))
	for _, item := range evidence {
		loc := item.Location
		if strings.EqualFold(filepath.Ext(loc.File), ".smali") && loc.Line > 0 &&
			(!strings.EqualFold(filepath.Clean(loc.File), filepath.Clean(site.File)) || loc.Line != site.Line) {
			continue
		}
		path := strings.ToLower(filepath.ToSlash(filepath.Clean(loc.File)))
		key := item.Type + "\x00" + item.Digest + "\x00" + path + "\x00" + fmt.Sprint(loc.Line)
		if index, exists := indices[key]; exists {
			result[index].Location = richerNetworkCallLocation(result[index].Location, loc)
			continue
		}
		indices[key] = len(result)
		result = append(result, item)
	}
	return result
}

// filterVendoredSigningLibraryNoise drops generic anti-analysis matches that
// come from the vendored com.android.apksig build-tool library: its
// isDebuggable helper and verifyIntegrity signature-block checks are the
// library's own plumbing, not the host app's anti-debug/anti-tamper
// protection. The resigning risk is reported by module.on_device_apk_resigning.
func filterVendoredSigningLibraryNoise(result *types.AnalysisResult) {
	for path, fa := range result.Files {
		if fa == nil {
			continue
		}
		path = strings.ToLower(filepath.ToSlash(path))
		apkSigningLibrary := strings.Contains(path, "com/android/apksig")
		pqcSignatureMath := hasHSSLMSSignatureMath(fa.SmaliClass) && !hasAndroidPackageSignatureVerifier(fa.SmaliClass)
		if !apkSigningLibrary && !pqcSignatureMath {
			continue
		}
		kept := fa.Matches[:0]
		for _, m := range fa.Matches {
			switch {
			case apkSigningLibrary && (m.Category == types.CategoryDebugDetection || m.Category == types.CategoryIntegrityCheck):
				continue
			case pqcSignatureMath && m.Category == types.CategorySignatureCheck &&
				m.Pattern == "Signature verification":
				continue
			}
			kept = append(kept, m)
		}
		fa.Matches = kept
	}
}

// hasHSSLMSSignatureMath recognizes post-quantum HSS/LMS signature-library
// implementation code even when R8 has shortened the original Bouncy Castle
// package names. It requires verifier code plus an HSS/LMS-specific API or
// operation name, rather than a bare verifySignature identifier.
func hasHSSLMSSignatureMath(class *types.SmaliClass) bool {
	if class == nil {
		return false
	}
	hasVerifier, hasHSSLMS := false, false
	for _, method := range class.Methods {
		if method.Name == "verifySignature" || method.Name == "verify" {
			hasVerifier = true
		}
		if strings.Contains(strings.ToLower(method.Name), "hss") || strings.Contains(strings.ToLower(method.Name), "lms") {
			hasHSSLMS = true
		}
		for _, call := range method.Invokes {
			name := strings.ToLower(call.Method)
			if strings.Contains(name, "hss") || strings.Contains(name, "lms") || name == "getlmspublickey" || name == "generatelmscontext" {
				hasHSSLMS = true
			}
		}
	}
	return hasVerifier && hasHSSLMS
}

// hasAndroidPackageSignatureVerifier keeps actual APK/package-integrity
// checks visible if a class also contains post-quantum cryptography helpers.
func hasAndroidPackageSignatureVerifier(class *types.SmaliClass) bool {
	if class == nil {
		return false
	}
	for _, method := range class.Methods {
		for _, call := range method.Invokes {
			owner := strings.ToLower(strings.ReplaceAll(call.Class, ".", "/"))
			if (strings.Contains(owner, "android/content/pm/packagemanager") || strings.Contains(owner, "android/content/pm/ipackagemanager")) &&
				(call.Method == "checkSignatures" || call.Method == "hasSigningCertificate" || call.Method == "getPackageInfo") {
				return true
			}
		}
	}
	return false
}

// dataflowWeakConfidence marks speculative slices. The backward slicer scores
// every path (0.99 minus path length, minus a field indirection penalty, floor
// 0.55); flows at the floor are long, field-mediated chains — measured 34 of
// 93 data-flow findings on the clean markor scan (2026-11-04) sat at the
// floor, all carrying HIGH severity. A weak path stays visible but must not
// out-vote its own evidence: it is downgraded one severity step.
const dataflowWeakConfidence = 0.70

// downgradeDataflowSeverity lowers high and critical severities one step for
// weak-confidence flows; medium and below already describe their own weight.
func downgradeDataflowSeverity(severity string) string {
	switch types.ParseSeverity(severity) {
	case types.SeverityCritical:
		return types.SeverityHigh.String()
	case types.SeverityHigh:
		return types.SeverityMedium.String()
	default:
		return severity
	}
}

// gnnBenignMethodDiagnostics collects per-method GNN diagnostics where the
// model predicted the benign class yet failed its own quality gate. Retain
// this disagreement as context; the protection taxonomy is not a safety vote.
func gnnBenignMethodDiagnostics(diag *types.GNNDiagnostics) map[string]types.GNNMethodDiagnostic {
	if diag == nil {
		return nil
	}
	out := make(map[string]types.GNNMethodDiagnostic)
	for _, m := range diag.Methods {
		if m.Method == "" || m.PredictedClass == "" {
			continue
		}
		if m.PredictedClass == gnnBenignClassName && !m.PassesQualityGate {
			out[m.Method] = m
		}
	}
	return out
}

// gnnBenignClassName mirrors gnn.VulnBenign's taxonomy name; the pipeline
// package does not import the model bridge, so the stable string is used.
const gnnBenignClassName = "benign"

func typedFindingFromDataFlow(flow types.DataFlowFinding, gnnBenign map[string]types.GNNMethodDiagnostic) finding.Finding {
	taxonomy := finding.TaxonomyForRule("dataflow." + flow.Category)
	title := "Static data-flow candidate: " + flow.Category
	evidence := flow.Source + " -> " + flow.Sink
	if flow.ExploitChain != "" {
		title = "Static path: " + flow.ExploitChain
		evidence = flow.ExploitChain + ": " + evidence
	}
	severity := flow.Severity
	status := "static_flow"
	kind := finding.KindVulnerability
	if strings.HasPrefix(flow.Category, "malware_") {
		kind, status = finding.KindMalware, "proven_static_flow"
		title = "Static sensitive-data / command path: " + flow.Category
		taxonomy.CWE, taxonomy.MASVS = nil, nil
	}
	if localTextComponentLaunch(flow) {
		kind, severity, status = finding.KindInventory, "info", "observation"
		title = "User-entered data supplied to a component launch"
		taxonomy.CWE, taxonomy.MASVS = nil, nil
	}
	unknownContainerOrigin := true
	for _, source := range strings.Split(flow.Source, " | ") {
		if !strings.HasPrefix(source, "[unverified container origin] ") {
			unknownContainerOrigin = false
			break
		}
	}
	if unknownContainerOrigin {
		kind, severity, status = finding.KindInventory, "info", "unverified_input_origin"
		title = "Input origin needs verification: " + flow.Category
		taxonomy.CWE, taxonomy.MASVS = nil, nil
	}
	unresolvedDispatch := false
	if strings.HasPrefix(flow.Category, "malware_") || flow.Category == "dynamic_class_loading" || flow.Category == "reflection_invocation" {
		for _, step := range flow.Path {
			if step.Type == "unresolved_dispatch" {
				unresolvedDispatch = true
				break
			}
		}
	}
	if unresolvedDispatch {
		kind, severity, status = finding.KindInventory, "info", "unresolved_dispatch"
		title = "Call target needs verification: " + flow.Category
		taxonomy.CWE, taxonomy.MASVS = nil, nil
	}
	if status == "proven_static_flow" {
		if len(flow.Path) == 0 {
			status = "static_flow_needs_verification"
		}
		for _, step := range flow.Path {
			if step.Type == "jni_bridge" || strings.Contains(step.Type, "truncat") || strings.Contains(step.Type, "incomplete") {
				status = "static_flow_needs_verification"
				break
			}
		}
	}
	localPreferencePath := flow.Category == "path_traversal" && strings.HasPrefix(flow.Source, "Landroid/content/SharedPreferences;->get")
	if flow.Category == "path_traversal" && strings.HasPrefix(flow.Sink, "Ljava/io/File;-><init>(") {
		kind, severity, status = finding.KindInventory, "info", "observation"
		title = "External input used to construct a filesystem path"
		taxonomy.CWE, taxonomy.MASVS = nil, nil
	}
	if flow.Category == "ssrf" && (strings.HasPrefix(flow.Sink, "Ljava/net/URL;-><init>(") || strings.HasPrefix(flow.Sink, "Lokhttp3/Request$Builder;->url(")) {
		kind, severity, status = finding.KindInventory, "info", "observation"
		title = "External input used to construct a URL"
		taxonomy.CWE, taxonomy.MASVS = nil, nil
	}
	if localPreferencePath {
		kind, severity, status = finding.KindInventory, "info", "observation"
		title = "Stored preference reaches " + flow.Category + " API"
		taxonomy.CWE, taxonomy.MASVS = nil, nil
	}
	// Standard WebViewClient boilerplate: shouldOverrideUrlLoading forwards
	// the request URL (WebResourceRequest.getUrl or the string argument) to
	// the same WebView so links open in-app instead of an external browser.
	// Framework plumbing, not injection — observed on the dropper's WebView
	// client (آۋۻؾ۹/ت.smali) and counted against Vulnerabilities for no reason.
	if flow.Category == "webview_injection" && strings.HasPrefix(flow.Sink, "Landroid/webkit/WebView;->loadUrl") &&
		(strings.Contains(flow.Source, "Landroid/webkit/WebResourceRequest;->getUrl") ||
			strings.Contains(flow.Source, "->shouldOverrideUrlLoading(")) {
		kind, severity, status = finding.KindInventory, "info", "observation"
		title = "WebView client forwards the request URL to its own WebView"
		taxonomy.CWE, taxonomy.MASVS = nil, nil
	}
	var entryPointLimit string
	switch flow.InputContext {
	case frameworkSDKFlow:
		entryPointLimit = "The retained method matches AndroidX framework dispatch or PROCESS_TEXT menu compatibility code in a classified SDK. This path does not establish that an external caller controls a class/method selector or destination component. The flow is retained for review."
		title = "SDK framework dispatch input review"
	case localInstallerFlow:
		entryPointLimit = "The retained source is a file read or stored preference inside a statically identified reflective installer. External control of the storage or reflective selector is unverified; installer capability is reported separately as a threat technique."
		title = "Local installer input review"
	case privateProviderFlow:
		entryPointLimit = "The manifest declares exported=false. The retained path starts at the provider callback and does not establish an external URI grant or another external caller."
		title = "Private provider file access review"
	case privateInstallStatus:
		entryPointLimit = "The manifest declares a private receiver and the source reads a package installation status extra. Review the installation callback and PendingIntent exposure to determine who can supply this input."
		title = "Private installation callback input review"
	case privateReceiverEntry:
		entryPointLimit = "The manifest does not export this receiver, so no external caller can deliver the Intent that starts this path. The retained slice describes app-internal message handling, not an externally reachable hijack entry point."
		title = "Private receiver input review"
	case privateLifecycleEntry:
		entryPointLimit = "The lifecycle callback belongs to a component, or is inherited only by components, that the owning APK manifest does not export. The retained path does not establish external Intent control; forwarding components, PendingIntent exposure and activity results need separate review."
		title = "Private component input review"
	}
	if entryPointLimit != "" {
		kind, severity, status = finding.KindInventory, "info", "needs_context"
		taxonomy.CWE, taxonomy.MASVS = nil, nil
	}
	// Data-flow findings located inside recovered adversarial containers are
	// the dropper's own techniques, not exploitable defects of the analyzed
	// app: a component-hijack path in the dropped stage-2 is how the malware
	// receives its commands (observed: ipc_or_deep_link_to_component_hijack
	// HIGH in the InMemoryDexClassLoader image). Routing them into
	// Vulnerabilities re-inflated the score the malware routing fixed.
	if kind == finding.KindVulnerability && isRecoveredContainerPath(flow.Location.File) {
		kind = finding.KindMalware
	}
	if flow.Confidence < dataflowWeakConfidence {
		if strings.HasPrefix(flow.Category, "malware_") && status == "proven_static_flow" {
			status = "static_flow_weak_slice"
		}
		if kind == finding.KindVulnerability {
			severity = downgradeDataflowSeverity(flow.Severity)
			status = "static_flow_weak_slice"
		}
	}
	// A model opinion below its own quality gate cannot invalidate a static
	// source-to-sink path. Record it without changing the evidence severity.
	var gnnDiag types.GNNMethodDiagnostic
	gnnDisagrees := false
	if diag, ok := gnnBenign[flow.Location.Method]; ok && kind == finding.KindVulnerability {
		gnnDiag, gnnDisagrees = diag, true
		status = "static_flow_model_disagreement"
	}
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: "dataflow." + flow.Category, Detector: "summary_dataflow",
		Kind: kind, Category: flow.Category,
		Title:       title,
		Description: flow.Source + " flows to " + flow.Sink,
		Severity:    severity, Confidence: flow.Confidence,
		EvidenceType: "data_flow", Evidence: evidence,
		Location: finding.Location{File: flow.Location.File, Line: flow.Location.Line, Method: flow.Location.Method},
		CWE:      taxonomy.CWE, MASVS: taxonomy.MASVS,
	})
	item.Steps = make([]finding.Step, len(flow.Path))
	for i, step := range flow.Path {
		item.Steps[i] = finding.Step{File: step.File, Method: step.Method, Type: step.Type, Line: step.Line}
	}
	item.Explanation = &finding.Explanation{Status: status, Summary: item.Description,
		Conditions:  []string{flow.Source + " -> " + flow.Sink},
		Limitations: []string{"This is a static data-flow result, not observed device execution. Reachability, attacker control, sanitization and runtime platform behavior still need verification."},
		NextChecks:  []string{"Inspect the retained path and any analysis truncation before concluding exploitability."}}
	if entryPointLimit != "" {
		item.Explanation.Limitations = append(item.Explanation.Limitations, entryPointLimit)
		item.Evidence = append(item.Evidence, finding.NewEvidence("manifest_component", "Explicit non-exported component declaration",
			`android:exported="false"`, finding.Location{File: "AndroidManifest.xml"}))
	}
	if gnnDisagrees {
		item.Explanation.Limitations = append(item.Explanation.Limitations,
			fmt.Sprintf("The GNN protection classifier predicted %q with confidence %.2f below its quality gate. This prediction does not resolve input control or invalidate the retained static path.",
				gnnDiag.PredictedClass, gnnDiag.Confidence))
	}
	if localPreferencePath {
		item.Explanation.Limitations = append(item.Explanation.Limitations, "Reading app-local preferences does not establish attacker control. Trace an external value into the stored preference before treating this path as a vulnerability.")
	}
	if unknownContainerOrigin {
		item.Explanation.Limitations = append(item.Explanation.Limitations,
			"A Bundle or Parcel read does not establish attacker control. The container's origin was not traced to an external entry point; this candidate is retained as inventory and does not raise the risk score.")
	}
	if unresolvedDispatch {
		item.Explanation.Limitations = append(item.Explanation.Limitations,
			"The slice expanded a virtual/interface call to multiple implementations without resolving the receiver. It does not establish that this loader or reflection method can receive the reported input; the path is retained as inventory.")
		item.Explanation.NextChecks = append(item.Explanation.NextChecks, "Resolve the receiver and any R8 merged-class discriminator at each unresolved_dispatch step before asserting a source-to-sink path.")
	}
	return item
}

func localTextComponentLaunch(flow types.DataFlowFinding) bool {
	if flow.Category != "intent_redirection" || flow.Label&uint64(dataflow.LabelUserInput) == 0 ||
		flow.Label&uint64(dataflow.LabelIntent|dataflow.LabelNetwork) != 0 || !dataflow.IsLocalTextInputSource(flow.Source) {
		return false
	}
	for _, step := range flow.Path {
		if step.Type == "component_selector" || strings.Contains(step.Method, "Landroid/content/Intent;->parseUri(") || strings.Contains(step.Method, "Landroid/content/Intent;->setClassName(") {
			return false
		}
	}
	return true
}

// dedupeDataflows collapses flows that share the same sink site: one
// category + sink + file + line with several source variants is ONE finding,
// not N. The highest severity/confidence variant is kept and the other
// sources are preserved in its path/conditions context.
func dedupeDataflows(flows []types.DataFlowFinding) []types.DataFlowFinding {
	if len(flows) == 0 {
		return flows
	}
	type key struct {
		category, sink, file, inputContext string
		line                               int
	}
	order := make([]key, 0, len(flows))
	byKey := make(map[key]int, len(flows))
	out := make([]types.DataFlowFinding, 0, len(flows))
	for _, flow := range flows {
		// Keep distinct trust-boundary conclusions separate. A private
		// component path must not absorb an externally reachable path to the
		// same sink (or vice versa), because the typed conversion applies
		// different severity and evidence based on InputContext.
		k := key{flow.Category, flow.Sink, flow.Location.File, flow.InputContext, flow.Location.Line}
		idx, ok := byKey[k]
		if !ok {
			byKey[k] = len(out)
			order = append(order, k)
			out = append(out, flow)
			continue
		}
		kept := &out[idx]
		if dataflowSeverityRank(flow.Severity) > dataflowSeverityRank(kept.Severity) ||
			(dataflowSeverityRank(flow.Severity) == dataflowSeverityRank(kept.Severity) && flow.Confidence > kept.Confidence) {
			// Merge the previously absorbed sources into the promoted one.
			flow.Path = append(append([]types.DataFlowStep(nil), flow.Path...), kept.Path...)
			flow.Source = flow.Source + " | " + kept.Source
			out[idx] = flow
			continue
		}
		kept.Source = kept.Source + " | " + flow.Source
		kept.Path = append(kept.Path, flow.Path...)
	}
	return out
}

func dataflowSeverityRank(severity string) int {
	switch types.ParseSeverity(severity) {
	case types.SeverityCritical:
		return 5
	case types.SeverityHigh:
		return 4
	case types.SeverityMedium:
		return 3
	case types.SeverityLow:
		return 2
	case types.SeverityInfo:
		return 1
	default:
		return 0
	}
}

func typedFindingFromMatch(match types.Match, artifactHash string) finding.Finding {
	info := types.GetCategoryInfo(match.Category)
	title := info.Name
	if title == "" {
		title = string(match.Category)
	}
	description := strings.TrimSpace(match.Context)
	if description == "" {
		description = strings.TrimSpace(match.ReasonForSeverity)
	}
	ruleID := ""
	detector := "legacy_match"
	if match.Metadata != nil {
		ruleID = match.Metadata["rule_id"]
		if name := firstNonEmpty(match.Metadata["rule_name"], match.Metadata["title"]); name != "" {
			title = name
		}
		if value := match.Metadata["detector"]; value != "" {
			detector = value
		}
	}
	confidence := match.Scored.Confidence
	if confidence == 0 {
		confidence = confidenceNumber(match.Confidence, match.Severity, match.IsCritical)
	}
	evidenceType := match.EvidenceType
	if evidenceType == "" {
		evidenceType = "static_match"
	}
	evidence := match.ResolvedContext
	if evidence == "" {
		evidence = match.Pattern
	}
	if evidence == "" {
		evidence = match.Text
	}
	cwe, masvs := taxonomyForCategory(match.Category)
	kind := findingKind(match.Category)
	explicitKind := finding.Kind(strings.ToLower(strings.TrimSpace(match.Metadata["finding_kind"])))
	switch explicitKind {
	case finding.KindInventory, finding.KindMalware, finding.KindVulnerability, finding.KindHardening:
		kind = explicitKind
	default:
		if match.Explanation != nil && match.Explanation.Status == "observation" && kind != finding.KindHardening {
			kind = finding.KindInventory
		}
	}
	// Preserve identity while correcting the interpretation of legacy labels.
	if ruleID == "" && !(match.Category == types.CategoryDynamicLoad && (match.Pattern == "System.load computed path" || match.Pattern == "loadLibrary computed name")) {
		ruleID = finding.RuleID(string(match.Category), title)
	}
	if artifact := match.Metadata[minifiedGMSProtectionContext]; artifact != "" && weakGMSProtectionMatch(match) {
		kind, match.Severity = finding.KindInventory, types.SeverityInfo
		description = "A legacy environment-check token was found in code attributed to " + artifact + ". It does not establish application protection behavior."
		match.Explanation = &finding.Explanation{Status: "observation", Summary: description,
			Limitations: []string{"Source-file metadata and SDK linkage support attribution, not proof that the SDK is genuine or that this token executes."}}
	}
	if kind == finding.KindVulnerability && match.Severity == types.SeverityInfo && explicitKind == "" {
		kind = finding.KindInventory
		title = info.Name + " review candidate"
		description = "Informational static reference retained for review; an exploitable defect has not been established."
		match.Explanation = &finding.Explanation{Status: "observation", Summary: description,
			Limitations: []string{firstNonEmpty(match.FalsePositiveHints, match.ReasonForSeverity, "The legacy category alone does not establish a vulnerability.")},
			NextChecks:  []string{firstNonEmpty(match.RequiredNextEvidence, "Verify runtime reachability, caller control and validation before concluding exploitability.")}}
	}
	if match.Category == types.CategoryCleartextTraffic && strings.HasPrefix(strings.ToLower(match.Pattern), "http://") {
		kind, match.Severity = finding.KindInventory, types.SeverityInfo
		title = "HTTP URL reference"
		description = "A static HTTP URI was found. A hyperlink, schema identifier or constant does not establish cleartext application traffic."
		match.Explanation = &finding.Explanation{Status: "observation", Summary: description,
			NextChecks: []string{"Trace the URI into an actual network request and verify the effective Android network security policy."}}
	}
	if match.Category == types.CategoryDeepLinkVuln && (strings.Contains(match.Pattern, `android:scheme="content"`) || strings.Contains(match.Pattern, `android:scheme="file"`)) {
		kind, match.Severity = finding.KindInventory, types.SeverityInfo
		title = "Platform URI intent filter"
		description = "A file/content URI intent filter is declared. These platform schemes are not evidence of custom deep-link hijacking."
		match.Explanation = &finding.Explanation{Status: "observation", Summary: description}
	}
	if match.Category == types.CategoryDynamicLoad && (match.Pattern == "System.load computed path" || match.Pattern == "loadLibrary computed name") {
		kind = finding.KindInventory
		match.Severity = types.SeverityInfo
		cwe, masvs = nil, nil
		title = "Native library load with unresolved argument"
		match.Explanation = &finding.Explanation{Status: "observation", Summary: "A native loader call was found, but its argument could not be resolved by the local constant analysis.",
			Limitations: []string{"An unresolved value does not establish attacker control, an unsafe search path or a downloaded library."},
			NextChecks:  []string{"Trace the argument to packaged library extraction or an external input. Source-to-loader paths are reported separately by the data-flow engine."}}
	}
	if kind == finding.KindInventory || kind == finding.KindHardening {
		cwe = nil // taxonomy must not turn an API observation into a defect
		masvs = nil
	}
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID:         ruleID,
		Detector:       detector,
		Kind:           kind,
		Category:       string(match.Category),
		Title:          title,
		Description:    description,
		Severity:       match.Severity.String(),
		Confidence:     confidence,
		EvidenceType:   evidenceType,
		Evidence:       evidence,
		ArtifactSHA256: artifactHash,
		Location: finding.Location{
			File:   match.File,
			Line:   match.Line,
			Column: match.Column,
			Class:  match.ClassName,
			Method: firstNonEmpty(match.MethodName, match.Method),
		},
		CWE:   cwe,
		MASVS: masvs,
	})
	if occurrences, err := strconv.Atoi(match.Metadata["pqc_reference_count"]); err == nil && occurrences > item.Occurrences {
		item.Occurrences = occurrences
	}
	if ids := match.Metadata["supporting_rules"]; ids != "" {
		item.SupportingFindings = strings.Split(ids, ", ")
	}
	if len(match.Evidence) > 0 {
		item.Evidence = append([]finding.Evidence(nil), match.Evidence...)
		for _, evidence := range item.Evidence {
			found := false
			for _, location := range item.Locations {
				if location == evidence.Location {
					found = true
					break
				}
			}
			if !found {
				item.Locations = append(item.Locations, evidence.Location)
			}
		}
	}
	item.Explanation = match.Explanation
	if item.Explanation == nil && (match.ReasonForSeverity != "" || match.FalsePositiveHints != "" || match.RequiredNextEvidence != "") {
		item.Explanation = &finding.Explanation{Status: "heuristic", Summary: firstNonEmpty(match.ReasonForSeverity, description)}
		if match.FalsePositiveHints != "" {
			item.Explanation.Limitations = []string{match.FalsePositiveHints}
		}
		if match.RequiredNextEvidence != "" {
			item.Explanation.NextChecks = []string{match.RequiredNextEvidence}
		}
	}
	if item.Explanation == nil {
		status := "heuristic"
		if item.Kind == finding.KindInventory {
			status = "observation"
		}
		item.Explanation = &finding.Explanation{Status: status, Summary: firstNonEmpty(description, title),
			Limitations: []string{"A static pattern or API reference alone does not establish execution, granted permissions or the behavior suggested by its label."}}
	}
	return normalizeRuntimeLoadingFinding(item)
}

func confidenceNumber(value string, severity types.Severity, critical bool) float64 {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "definitive", "certain":
		return 0.99
	case "high":
		return 0.9
	case "medium":
		return 0.7
	case "low":
		return 0.4
	}
	if critical || severity >= types.SeverityHigh {
		return 0.8
	}
	if severity == types.SeverityMedium {
		return 0.65
	}
	return 0.5
}

func findingKind(category types.Category) finding.Kind {
	switch category {
	case types.CategoryWeakCrypto, types.CategoryHardcodedSecret,
		types.CategoryCleartextTraffic, types.CategoryInsecureTLS,
		types.CategoryExportedComponent, types.CategoryPendingIntentVuln,
		types.CategoryDeepLinkVuln, types.CategoryJanusVuln,
		types.CategoryStrandHogg, types.CategoryZipSlip,
		types.CategoryVulnerability, types.CategoryCredential,
		types.CategoryPrivacy, types.CategoryRootBypass:
		return finding.KindVulnerability
	case types.CategoryMalware, types.CategoryMalwareCombo,
		types.CategoryBankingThreat, types.CategoryStealerIndicator,
		types.CategorySuspiciousNativePayload, types.CategorySuspiciousURL:
		return finding.KindMalware
	case types.CategorySecurity, types.CategorySignatureCheck,
		types.CategoryIntegrityCheck, types.CategoryTamperDetection,
		types.CategoryHashCheck, types.CategoryRootDetection,
		types.CategoryEmulatorDetection, types.CategoryDebugDetection,
		types.CategorySafetyNet, types.CategoryPlayIntegrity,
		types.CategorySSLPinning, types.CategoryCertCheck,
		types.CategoryAntiHook, types.CategoryAntiXposed:
		return finding.KindHardening
	default:
		return finding.KindInventory
	}
}

func taxonomyForCategory(category types.Category) ([]string, []string) {
	switch category {
	case types.CategoryWeakCrypto:
		return []string{"CWE-327"}, []string{"MASVS-CRYPTO-1"}
	case types.CategoryHardcodedSecret:
		return []string{"CWE-798"}, []string{"MASVS-STORAGE-1"}
	case types.CategoryCleartextTraffic:
		return []string{"CWE-319"}, []string{"MASVS-NETWORK-1"}
	case types.CategoryInsecureTLS:
		return []string{"CWE-295"}, []string{"MASVS-NETWORK-1"}
	case types.CategoryExportedComponent:
		return []string{"CWE-926"}, []string{"MASVS-PLATFORM-1"}
	case types.CategoryPendingIntentVuln:
		return []string{"CWE-927"}, []string{"MASVS-PLATFORM-1"}
	case types.CategoryDeepLinkVuln:
		return []string{"CWE-939"}, []string{"MASVS-PLATFORM-1"}
	case types.CategoryZipSlip:
		return []string{"CWE-22"}, []string{"MASVS-STORAGE-2"}
	default:
		return nil, nil
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
