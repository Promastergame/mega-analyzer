package pipeline

import (
	"fmt"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const (
	sniFactoryDeclarationRule = "android.tls.ip_sni_factory_declaration"
	resolverTLSProfileRule    = "android.profile.resolver_and_tls_hostname"
)

func detectNamedTLSSocketFactory(class *types.SmaliClass, analysis *types.FileAnalysis) {
	if class == nil || !strings.HasSuffix(serviceClassDescriptor(class.Name), "$SniIpSslSocketFactory") {
		return
	}
	base := serviceClassDescriptor(class.SuperClass)
	if base != "javax/net/ssl/SSLSocketFactory" && base != "android/net/SSLCertificateSocketFactory" {
		return
	}
	title := "TLS socket factory declaration with IP and SNI naming"
	location := finding.Location{File: analysis.Path, Line: 1, Class: class.Name}
	m := newMatch(types.CategoryNetwork, analysis.Path, 1, title, class.Name, false)
	m.ClassName = class.Name
	m.Severity, m.Score, m.EvidenceType = types.SeverityInfo, 0, "class_declaration"
	m.Metadata = map[string]string{"rule_id": sniFactoryDeclarationRule, "title": title, "finding_kind": "inventory"}
	m.Evidence = []finding.Evidence{finding.NewEvidence(m.EvidenceType, "DEX class and superclass", class.Name+" extends "+class.SuperClass, location)}
	m.Explanation = &finding.Explanation{Status: "observation", Summary: title,
		Limitations: []string{"The class declaration exposes its name and superclass. Destination addresses, SNI and their use require call-site evidence."}}
	analysis.Matches = append(analysis.Matches, m)
}

func apkArchiveObservations(result *types.AnalysisResult) []finding.Finding {
	if result.Run == nil || result.Run.APKArchive == nil {
		return nil
	}
	info := result.Run.APKArchive
	var out []finding.Finding
	// Extractor artifacts already carry the same outer-APK measurements at
	// the actual APK location. Metadata remains the source for embedded APKs
	// and scans that did not pass through extraction.
	if info.MalformedZIP64ExtraEntries > 0 || info.EmptyZIP64Entries > 0 {
		alreadyReported := false
		for _, artifact := range result.ArtifactFindings {
			if isZIP64RecoveryArtifact(artifact) {
				alreadyReported = true
				break
			}
		}
		if !alreadyReported {
			names := append([]string(nil), info.MalformedZIP64ExtraEntryNames[:min(2, len(info.MalformedZIP64ExtraEntryNames))]...)
			names = append(names, info.EmptyZIP64EntryNames...)
			artifact := newZIP64RecoveryArtifact("APK central directory", info.MalformedZIP64ExtraEntries, info.EmptyZIP64Entries, names)
			out = append(out, typedFindingFromArtifact(artifact))
		}
	}
	add := func(rule, title, desc, caveat string) {
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: rule, Detector: "apk_central_directory", Kind: finding.KindInventory,
			Category: string(types.CategoryManifestInfo), Title: title, Description: desc,
			Severity: "info", Confidence: 0.99, EvidenceType: "apk_central_directory", Evidence: desc,
			Location: finding.Location{File: "APK central directory"},
		})
		item.Explanation = &finding.Explanation{Status: "observation", Summary: desc, Limitations: []string{caveat}}
		out = append(out, item)
	}
	if info.DEXEntries >= 32 {
		desc := fmt.Sprintf("The APK contains %d primary DEX entries; %d inspected headers declare zero class definitions.", info.DEXEntries, info.EmptyDEXEntries)
		if result.CodeRecovery != nil && (result.CodeRecovery.Budgeted > 0 || result.CodeRecovery.Status == "incomplete") {
			desc += " Code recovery reached a limit or remains incomplete; this inventory does not establish complete DEX coverage."
		}
		add("android.archive.many_dex_entries", "Large multidex inventory", desc,
			"Large applications can legitimately use many DEX files. File count alone does not establish padding or deliberate resource exhaustion.")
		if info.EmptyDEXEntries >= 16 && info.EmptyDEXEntries*2 >= info.DEXEntries {
			item := finding.FromLegacy(finding.LegacyInput{
				RuleID: "android.archive.empty_dex_padding", Detector: "apk_dex_header_inventory", Kind: finding.KindMalware,
				Category: string(types.CategoryAntiAnalysis), Title: "Many empty DEX entries (possible padding)", Description: desc,
				Severity: "medium", Confidence: 0.8, EvidenceType: "dex_header", Evidence: desc,
				Location: finding.Location{File: "APK central directory"},
			})
			item.Explanation = &finding.Explanation{Status: "heuristic", Summary: desc,
				Limitations: []string{"Zero class definitions are read from DEX headers, without validating the full DEX. Padding intent and impact on other analyzers remain unverified."}}
			out = append(out, item)
		}
	}
	if info.ResourceFiles >= 8 && info.ShortFlatResources*10 >= info.ResourceFiles*9 {
		add("android.archive.short_flat_resource_names", "Short flat resource filenames",
			fmt.Sprintf("%d of %d res/ entries use flat one- or two-character basenames.", info.ShortFlatResources, info.ResourceFiles),
			"Resource packaging and shrinking can produce this layout. The packaging tool cannot be identified from filenames alone.")
	}
	if info.Files >= 8 && info.UniformDOSTimestamp != "" {
		add("android.archive.uniform_dos_timestamp", "Uniform ZIP timestamp",
			fmt.Sprintf("All %d file entries share DOS timestamp %s.", info.Files, info.UniformDOSTimestamp),
			"After packaging, a uniform timestamp cannot establish the date the APK or its contents were built.")
	}
	oversized := info.ManifestUncompressedBytes >= 5<<20
	ratio := float64(info.ManifestUncompressedBytes) / float64(max(info.ManifestCompressedBytes, 1))
	// Anti-unpacker resource-prefix trick (hundreds of entries below a path
	// that is also a primary file) and a manifest zip-bomb are independently
	// strong signals; each alone justifies leaving the zero-weight INFO tier.
	// The previous escalation additionally required >=32 skipped entries, so a
	// 852-descendant tree with a 938× manifest bomb and one skipped entry
	// stayed informational.
	criticalDescendants := info.ResourceTableDescendants + info.ManifestDescendants + info.DEXDescendants
	prefixTrick := criticalDescendants >= 32
	manifestBomb := oversized && ratio >= 100
	if criticalDescendants > 0 || manifestBomb || info.LeadingSlashEntries > 0 || info.NestedManifestEntries > 0 {
		omitted := result.Coverage.SkippedAPKResources
		var evidence []string
		if info.ResourceTableDescendants > 0 {
			evidence = append(evidence, fmt.Sprintf("The resources.arsc path is a file and a prefix for %d ZIP entries with randomized names — AndResGuard-style resource obfuscation doubling as an anti-unpacker layout.", info.ResourceTableDescendants))
		}
		if info.ManifestDescendants+info.DEXDescendants > 0 {
			evidence = append(evidence, fmt.Sprintf("Critical file-as-directory paths: %d descendants below AndroidManifest.xml and %d below classes*.dex.", info.ManifestDescendants, info.DEXDescendants))
		}
		if info.LeadingSlashEntries > 0 {
			evidence = append(evidence, fmt.Sprintf("%d ZIP entry names begin with a slash; rooted names are non-standard APK packaging and can confuse unpackers.", info.LeadingSlashEntries))
		}
		if info.NestedManifestEntries > 0 {
			evidence = append(evidence, fmt.Sprintf("%d non-root AndroidManifest.xml entries occur in subdirectories; these are not the install manifest.", info.NestedManifestEntries))
		}
		if info.EncryptedFlagEntries > 0 {
			evidence = append(evidence, fmt.Sprintf("%d ZIP entries carry the encryption flag; this header flag alone does not prove encrypted contents.", info.EncryptedFlagEntries))
		}
		if manifestBomb {
			evidence = append(evidence, fmt.Sprintf("AndroidManifest.xml declares %d expanded bytes from %d compressed bytes (%.0f×) — a decompression bomb against manifest parsers.", info.ManifestUncompressedBytes, info.ManifestCompressedBytes, ratio))
		}
		if omitted > 0 {
			evidence = append(evidence, fmt.Sprintf("Extraction omitted %d resource entries after ZIP integrity checks.", omitted))
		}
		add(apkArchiveAnomaliesRule, "Unusual APK ZIP structure", strings.Join(evidence, " "),
			"The ZIP layout can obstruct unpacking. Device behavior and the packer's intent remain unknown.")
		if prefixTrick || manifestBomb || info.LeadingSlashEntries > 0 || info.NestedManifestEntries >= 8 {
			item := &out[len(out)-1]
			item.Title = "Possible anti-analysis APK packaging"
			item.Kind, item.Category, item.Severity = finding.KindMalware, string(types.CategoryMalware), "medium"
			item.Confidence = 0.9
			item.Explanation.Status = "heuristic"
			if info.LeadingSlashEntries > 0 || (prefixTrick && manifestBomb && (criticalDescendants >= 200 || omitted >= 8)) {
				item.Severity = "high"
			}
		}
	}
	return out
}

func correlateAPKStaticProfiles(result *types.AnalysisResult, items []finding.Finding) []finding.Finding {
	if result.AppPackage == "" {
		return nil
	}
	byRule := make(map[string][]finding.Finding)
	for _, item := range items {
		byRule[item.RuleID] = append(byRule[item.RuleID], item)
	}
	var resolverProfiles []finding.Finding
	for _, factory := range byRule[sniFactoryDeclarationRule] {
		path := firstProfileFile(factory)
		outer, _, hasInner := strings.Cut(path, "$")
		if !hasInner {
			continue
		}
		var inputs []finding.Finding
		for _, resolver := range byRule[publicDNSURLRule] {
			if firstProfileFile(resolver) == outer+".smali" {
				inputs = append(inputs, resolver)
			}
		}
		if len(inputs) != 0 {
			resolverProfiles = append(resolverProfiles, staticAPKProfile(resolverTLSProfileRule,
				"Resolver URLs and TLS factory in the same class family",
				"Public resolver URLs occur in the outer class of the declared TLS socket factory.",
				"Static co-location leaves address selection, TLS hostname and the execution path unverified.",
				append([]finding.Finding{factory}, inputs...)...))
		}
	}
	profiles := slices.Clone(resolverProfiles)
	// Requiring a common ELF location keeps independent third-party libraries
	// from manufacturing a relationship between proxy and TLS markers.
	if len(resolverProfiles) != 0 && len(byRule["android.manifest.no_launcher_entry"]) != 0 &&
		len(byRule["android.manifest.lifecycle_receiver_max_priority"]) != 0 {
		for _, proxy := range byRule[nativeProxyRule] {
			tls, found := nativeProfileSupport(proxy, byRule[nativeTLSHostRule], "")
			if !found {
				continue
			}
			profiles = append(profiles, staticAPKProfile("android.profile.proxy_background_review",
				"Background proxy capability review",
				"Launcher and lifecycle declarations co-occur with proxy, WebSocket and TLS markers and a resolver-related class family.",
				"Static co-presence does not establish a boot-to-proxy call path, active tunneling or botnet operation.",
				proxy, tls, byRule["android.manifest.no_launcher_entry"][0],
				byRule["android.manifest.lifecycle_receiver_max_priority"][0], resolverProfiles[0]))
		}
	}
	for _, signing := range byRule["android.signing.google_namespace_public_aosp"] {
		if signing.Severity != "high" {
			continue // the existing signing rule requires verified platform signing and INSTALL_PACKAGES for high
		}
		for _, installer := range byRule[nativeInstallerRule] {
			key, found := nativeProfileSupport(installer, byRule[nativePublicKeyRule], "DSA public key")
			if !found {
				continue
			}
			profiles = append(profiles, staticAPKProfile("android.profile.privileged_install_review",
				"Privileged installation capability review",
				"The verified signing and permission finding co-occurs with installer markers and a parsed DSA public key.",
				"Installer reachability, actual privilege grants and use of the key to verify an APK remain unverified.",
				installer, signing, key))
		}
	}
	return profiles
}

func firstProfileFile(item finding.Finding) string {
	if len(item.Locations) == 0 {
		return ""
	}
	return strings.ReplaceAll(item.Locations[0].File, "\\", "/")
}

func nativeProfileSupport(primary finding.Finding, candidates []finding.Finding, evidencePrefix string) (finding.Finding, bool) {
	for _, candidate := range candidates {
		if len(candidate.Evidence) == 0 || !strings.HasPrefix(candidate.Evidence[0].Snippet, evidencePrefix) {
			continue
		}
		for _, loc := range candidate.Locations {
			if loc.File != "" && !strings.Contains(loc.File, "#code/") && slices.Contains(primary.Locations, loc) {
				return candidate, true
			}
		}
	}
	return finding.Finding{}, false
}

func staticAPKProfile(rule, title, description, limitation string, inputs ...finding.Finding) finding.Finding {
	location := finding.Location{File: firstProfileFile(inputs[0])}
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: rule, Detector: "apk_static_correlation", Kind: finding.KindInventory,
		Category: string(types.CategorySecurity), Title: title, Description: description,
		Severity: "info", Confidence: 0.95, EvidenceType: "static_co_observation", Evidence: description, Location: location,
	})
	for _, input := range inputs {
		item.SupportingFindings = append(item.SupportingFindings, input.Fingerprint)
		for _, loc := range input.Locations {
			if !slices.Contains(item.Locations, loc) {
				item.Locations = append(item.Locations, loc)
			}
		}
		if len(input.Evidence) != 0 {
			item.Evidence = append(item.Evidence, input.Evidence[0])
		}
	}
	item.Explanation = &finding.Explanation{Status: "needs_context", Summary: description, Limitations: []string{limitation}}
	return item
}
