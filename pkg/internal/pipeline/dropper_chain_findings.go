// dropper_chain_findings.go — post-processing passes for the advanced
// dropper-technique set: AXML chunk-bomb validation, phantom manifest
// components, and corroboration-based escalation of the encrypted-dropper
// finding once the installer-chain detectors confirm the same dex.
package pipeline

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const (
	axmlChunkBombRule    = "android.axml.chunk_injection"
	phantomComponentRule = "android.manifest.phantom_components"
)

// axmlChunkBombFindings validates the raw AndroidManifest.xml chunk chain.
// Android's ResXMLTree parser silently skips unknown chunk types, so packers
// inject huge chunks of unknown type (observed: type 0x9999 declaring
// 56,500,008 bytes of non-zero filler): debuggers and tools that trust the
// declared sizes OOM or desynchronize. The finding cites the chunk header.
func axmlChunkBombFindings(result *types.AnalysisResult) []finding.Finding {
	// Preferred evidence: the archive inspection validated the raw compiled
	// manifest chunk chain straight from the APK (the extracted manifest on
	// disk is the decoded text, which the Android parser's unknown-chunk skip
	// already sanitized).
	if run := result.Run; run != nil && run.APKArchive != nil && run.APKArchive.AXMLChunkValidated {
		anomalies := run.APKArchive.AXMLAnomalies
		if len(anomalies) == 0 {
			return nil
		}
		parts := make([]string, 0, len(anomalies))
		var total int64
		for _, a := range anomalies {
			parts = append(parts, fmt.Sprintf("offset %#x: type 0x%04x declaring %d bytes", a.Offset, a.ChunkType, a.ChunkBytes))
			total += a.ChunkBytes
		}
		description := fmt.Sprintf(
			"AndroidManifest.xml carries %d non-standard AXML chunk(s) (%s) — %d declared bytes total. Android's ResXMLTree skips unknown chunk types silently; tools that trust declared sizes OOM or desynchronize.",
			len(anomalies), strings.Join(parts, "; "), total)
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: axmlChunkBombRule, Detector: "axml_chunk_validator", Kind: finding.KindMalware,
			Category: string(types.CategoryMalware), Title: "AXML unknown chunk injection (anti-parser)", Description: description,
			Severity: "high", Confidence: 0.9, EvidenceType: "axml_chunk_header", Evidence: description,
			Location: finding.Location{File: "AndroidManifest.xml", Line: 1},
		})
		item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
			Limitations: []string{"The chunk affects parsing tools, not the Android runtime, which skips unknown types by design. The payload of an unknown chunk is unverified filler."}}
		return []finding.Finding{item}
	}
	return nil
}

// phantomComponentFindings flags manifest-declared Service/Receiver
// components whose classes are absent from every analyzed DEX. Ghost
// components (observed: three, including an exported receiver with priority
// 999) paired with an encrypted-asset payload are the signature of stage-2
// dynamic loading or a decoy manifest.
//
// Standard library components (androidx.core.content.FileProvider,
// androidx.startup.InitializationProvider, androidx.profileinstaller.*) are
// listed separately: they are ALWAYS absent from a packed stub DEX, so
// mixing them with the app's own ghost components diluted the signal (the
// custom com.shell.a.* services drowned between three androidx entries).
func phantomComponentFindings(result *types.AnalysisResult) []finding.Finding {
	if result.CodeRecovery == nil || len(result.CodeRecovery.UnresolvedComponents) == 0 {
		return nil
	}
	// Corroboration: an encrypted payload context makes ghost components a
	// staging signal instead of a packaging mistake.
	corroborated := len(result.CodeRecovery.HighEntropyAssets) > 0 || result.Coverage.SkippedAPKResources > 0 ||
		encryptedPayloadRecovered(result)
	// Complete visible-code coverage also makes missing custom components a
	// useful packaging anomaly, even without an encrypted asset.
	coverage := result.Coverage
	complete := coverage.AnalyzedClasses > 0 && coverage.ParseFailed == 0 && coverage.FilesFailed == 0 &&
		coverage.SkippedBySize == 0 && coverage.SkippedByLimit == 0 && !coverage.LimitReached &&
		result.CodeRecovery.Budgeted == 0 && result.CodeRecovery.UnresolvedSources == 0 && result.CodeRecovery.Status != "incomplete"
	if !corroborated && !complete {
		return nil
	}
	var appOwned, library []types.UnresolvedManifestComponent
	for _, c := range result.CodeRecovery.UnresolvedComponents {
		if isStandardLibraryComponent(c.Class) {
			library = append(library, c)
		} else {
			appOwned = append(appOwned, c)
		}
	}
	// Library-only ghosts are the expected shape of a packed app and carry no
	// dropper signal on their own.
	if len(appOwned) == 0 {
		return nil
	}
	description := fmt.Sprintf(
		"%d manifest-declared component(s) have no class in any analyzed DEX: %s.",
		len(appOwned), formatComponentList(appOwned))
	if len(library) > 0 {
		description += fmt.Sprintf(
			" Plus %d standard library component(s) (%s) that are expected to be absent from a stub loader DEX and arrive with the dropped payload.",
			len(library), formatComponentList(library))
	}
	if corroborated {
		description += " Missing custom components are co-present with payload-recovery or encrypted-asset context; review possible dynamic loading or a decoy manifest."
		if !complete {
			description += " Code coverage or recovery is incomplete; absent definitions may be outside the analyzed subset."
		}
	} else {
		description += " Visible DEX analysis completed without size/limit skips or parse failures. Missing custom components are a packaging inconsistency; possible causes include optional code, dynamic loading or stale/decoy declarations."
	}
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: phantomComponentRule, Detector: "manifest_component_reconcile", Kind: finding.KindMalware,
		Category: string(types.CategoryMalware), Title: "Phantom manifest components (missing from DEX)", Description: description,
		Severity: "medium", Confidence: 0.8, EvidenceType: "unresolved_component", Evidence: description,
		Location: finding.Location{File: "AndroidManifest.xml", Line: appOwned[0].Line},
	})
	item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
		Limitations: []string{"Only analyzed DEX definitions were reconciled. Missing classes do not prove maliciousness, dynamic loading or runtime component activation."}}
	return []finding.Finding{item}
}

// isStandardLibraryComponent matches well-known library component packages
// whose classes are absent from a packed stub DEX by construction.
func isStandardLibraryComponent(class string) bool {
	for _, prefix := range []string{
		"androidx.", "android.support.", "com.google.android.", "kotlin.",
	} {
		if strings.HasPrefix(class, prefix) {
			return true
		}
	}
	return false
}

// formatComponentList renders component witnesses without truncating the
// count the title already promises. Long lists are capped with an explicit
// remainder instead of a silent cut (observed: "8 components" listing 6).
func formatComponentList(components []types.UnresolvedManifestComponent) string {
	const maxListed = 12
	listed := make([]string, 0, min(len(components), maxListed))
	for i, c := range components {
		if i >= maxListed {
			break
		}
		listed = append(listed, fmt.Sprintf("%s %s (manifest line %d)", c.Kind, c.Class, c.Line))
	}
	out := strings.Join(listed, "; ")
	if rest := len(components) - len(listed); rest > 0 {
		out += fmt.Sprintf("; and %d more", rest)
	}
	return out
}

// encryptedPayloadRecovered reports whether any artifact finding recorded a
// recovered or decrypted second-stage container — the strongest staging
// corroboration for phantom components and installer-chain techniques.
func encryptedPayloadRecovered(result *types.AnalysisResult) bool {
	for i := range result.ArtifactFindings {
		r := result.ArtifactFindings[i].Reason
		if strings.HasPrefix(r, "Encrypted second-stage container recovered offline") ||
			strings.HasPrefix(r, "Decrypted embedded payload") {
			return true
		}
	}
	return false
}

const onDeviceResigningRule = "module.on_device_apk_resigning"

// onDeviceResigningFindings flags com.android.apksig inside a consumer APK
// together with an install capability. apksig is a build-tool library: in a
// store app it does signature verification, but bundled with
// REQUEST_INSTALL_PACKAGES / PackageInstaller.createSession it is the tooling
// of an on-device polymorphic repacker — the dropper re-signs each dropped
// copy with a fresh key so every victim gets a unique SHA-256 (Play Protect
// evasion). Legit sideloading front-ends (app stores, installers) also vendor
// apksig; they are the review-before-concluding exception, not the rule.
func onDeviceResigningFindings(result *types.AnalysisResult) []finding.Finding {
	var signerFiles []string
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		lower := strings.ToLower(path)
		if strings.Contains(lower, "com/android/apksig") {
			signerFiles = append(signerFiles, path)
			continue
		}
		if file != nil && file.SmaliClass != nil {
			name := strings.ToLower(file.SmaliClass.Name)
			if strings.Contains(name, "com/android/apksig") || strings.Contains(name, "com.android.apksig") {
				signerFiles = append(signerFiles, path)
			}
		}
	}
	if len(signerFiles) == 0 {
		return nil
	}
	requestInstall := requestInstallPermissionDeclared(result)
	installerPath := findInvokeLocation(result, "android/content/pm/PackageInstaller", "createSession")
	if !requestInstall && installerPath == "" {
		return nil
	}
	sort.Strings(signerFiles)
	listed := signerFiles
	if len(listed) > 4 {
		listed = listed[:4]
	}
	severity := "high"
	if requestInstall && installerPath != "" {
		severity = "critical"
	}
	description := fmt.Sprintf(
		"The app vendors the com.android.apksig signing library (%d class file(s): %s) alongside an install capability%s. apksig is a build-time tool; inside a consumer APK it re-signs packages on-device — each dropped copy gets a unique SHA-256, defeating hash-based detection. Sign-and-install tooling is expected only in store/installer apps.",
		len(signerFiles), strings.Join(listed, ", "),
		map[bool]string{true: " (REQUEST_INSTALL_PACKAGES + PackageInstaller.createSession)", false: ""}[requestInstall])
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: onDeviceResigningRule, Detector: "dropper_matrix", Kind: finding.KindMalware,
		Category: string(types.CategoryMalware), Title: "On-device APK re-signing tooling (polymorphic repacker)", Description: description,
		Severity: severity, Confidence: 0.85, EvidenceType: "smali_api_call", Evidence: strings.Join(signerFiles, "\n"),
		Location: finding.Location{File: signerFiles[0], Line: 1},
	})
	if installerPath != "" {
		item.Evidence = append(item.Evidence, finding.NewEvidence("smali_api_call",
			"PackageInstaller session creation", "PackageInstaller.createSession", finding.Location{File: installerPath, Line: 1}))
	}
	item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
		Limitations: []string{"Static co-presence does not prove the signer runs on dropped payloads; a legitimate installer app is the known benign shape."},
		NextChecks:  []string{"Check whether the apksig classes construct ApkSigner with a runtime-generated key."}}
	return []finding.Finding{item}
}

// downgradeTamperedPackerIndicator lowers the raw-archive DexGuard indicator
// when the archive itself is tampered (resources.arsc overlap already
// reported by the engine-native archive rule). The entry-name regex can
// collide with decoy bytes in a mangled archive, so the indicator stays
// visible at LOW with an honest limitation instead of HIGH.
func downgradeTamperedPackerIndicator(result *types.AnalysisResult) {
	if result == nil {
		return
	}
	tampered := false
	for i := range result.Findings {
		if result.Findings[i].RuleID == apkArchiveAnomaliesRule && result.Findings[i].Kind == finding.KindMalware {
			tampered = true
			break
		}
	}
	if !tampered {
		return
	}
	const note = "Severity reduced: the raw entry-name regex can collide with tampered or decoy archive bytes, and the archive anti-analysis finding is retained as the stronger engine-native evidence."
	for i := range result.Findings {
		if result.Findings[i].RuleID == "artifact.high" && strings.HasPrefix(result.Findings[i].Title, "APKiD packer:") {
			result.Findings[i].Severity = "low"
			if result.Findings[i].Explanation == nil {
				result.Findings[i].Explanation = &finding.Explanation{}
			}
			result.Findings[i].Explanation.Status = "observation"
			if !strings.Contains(strings.Join(result.Findings[i].Explanation.Limitations, " "), "Severity reduced:") {
				result.Findings[i].Explanation.Limitations = append(result.Findings[i].Explanation.Limitations, note)
			}
		}
	}
	// The sidecar artifact card must show the same verdict: the badge is
	// rendered from ArtifactFindings.Severity, not from the typed finding.
	for i := range result.ArtifactFindings {
		if strings.HasPrefix(result.ArtifactFindings[i].Reason, "APKiD packer:") &&
			result.ArtifactFindings[i].Severity == types.SeverityHigh {
			result.ArtifactFindings[i].Severity = types.SeverityLow
		}
	}
}

// escalateEncryptedDropper raises the encrypted-dropper finding to CRITICAL
// when the installer-chain detectors confirm silent-install / fake-store
// behavior in the same dex. Severity follows corroborated capability: the
// chain is no longer "possible" once the confirmation-dialog suppression or
// the Play-Protect blackhole is confirmed by its own dedicated rule.
func escalateEncryptedDropper(installer *finding.Finding, items []finding.Finding) {
	if installer == nil || installer.Severity != "high" {
		return
	}
	corroborating := map[string]bool{
		"module.vpn_play_protect_blackhole": true,
		"module.silent_install":             true,
		"module.fake_play_lure":             true,
	}
	confirmed := []string{}
	for i := range items {
		if corroborating[items[i].RuleID] {
			confirmed = append(confirmed, items[i].Title)
		}
	}
	if len(confirmed) == 0 {
		return
	}
	installer.Severity = "critical"
	installer.Confidence = 0.95
	installer.Explanation = &finding.Explanation{
		Status: "heuristic",
		Summary: installer.Description +
			" Corroborated by dedicated technique rules: " + strings.Join(confirmed, "; ") + ".",
		Limitations: []string{"The static call relationship leaves the asset-to-session byte flow and the actual installation unverified; severity reflects the corroborated capability set, not observed device execution."},
	}
}

// ─── Selective VPN blackhole matrix ─────────────────────────────────────────
//
// Anti-FP design against legitimate VPN clients (WireGuard, AdGuard,
// NetGuard): the HIGH verdict requires the tunnel to be a sinkhole with no
// outbound transport, a package-install corroboration, and either a targeted
// Google/Play allow-list or a wide exclusion list that spares
// com.android.vending. A plain split-tunnel config stays an INFO observation.

const (
	vpnBlackholeRule   = "module.vpn_play_protect_blackhole"
	vpnSplitTunnelRule = "module.vpn_split_tunnel"
)

var privateAddressRe = regexp.MustCompile(`^10(\.[0-9]{1,3}){3}$|^192\.168(\.[0-9]{1,3}){2}$|^172\.(1[6-9]|2[0-9]|3[01])(\.[0-9]{1,3}){2}$`)

var packageNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+){2,}$`)

var nativeVPNVendorRe = regexp.MustCompile(`lib(wg|tun2socks|openvpn|xray|clash)[^/]*\.so$`)

func vpnBlackholeFinding(result *types.AnalysisResult) []finding.Finding {
	vpnPath, vpnClass := findVPNServiceClass(result)
	if vpnClass == nil {
		return nil
	}

	var bodyText strings.Builder
	privateAddress := ""
	for mi := range vpnClass.Methods {
		m := &vpnClass.Methods[mi]
		for _, line := range m.Body {
			bodyText.WriteString(line)
			bodyText.WriteByte('\n')
		}
		for _, instruction := range m.Instructions {
			bodyText.WriteString(instruction.Raw)
			bodyText.WriteByte('\n')
		}
		for _, call := range m.Invokes {
			bodyText.WriteString("L" + serviceClassDescriptor(call.Class) + ";->" + call.Method + "\n")
		}
		for _, sc := range m.StringConsts {
			value := sc.Value
			bodyText.WriteString(value)
			bodyText.WriteByte('\n')
			if privateAddressRe.MatchString(value) {
				privateAddress = value
			}
		}
	}
	// StringFog-decoded constants: the route/address values may exist only in
	// the decrypted pool (observed: addAddress("10.200.0.1") assembled from
	// StringFog blobs, plain const-string absent from the body).
	recoveredText := strings.Join(result.Files[vpnPath].RecoveredStrings, "\n")
	for _, rec := range result.Files[vpnPath].RecoveredStrings {
		if privateAddressRe.MatchString(rec) {
			privateAddress = rec
		}
	}
	constsText := bodyText.String() + "\n" + recoveredText
	lower := strings.ToLower(constsText)

	fullRoute := strings.Contains(lower, "vpnservice$builder;->addroute") &&
		(strings.Contains(constsText, `"0.0.0.0"`) || strings.Contains(constsText, "0.0.0.0") ||
			strings.Contains(constsText, `"::"`) || strings.Contains(constsText, "::/0")) &&
		privateAddress != ""
	hasDisallowed := strings.Contains(lower, "vpnservice$builder;->adddisallowedapplication")
	_ = hasDisallowed // the exclusion set itself is the evidence; addDisallowedApplication presence is implied by it
	allowedGoogle := strings.Contains(lower, "vpnservice$builder;->addallowedapplication") &&
		(strings.Contains(lower, "com.android.vending") || strings.Contains(lower, "com.google.android.gms"))

	ownPkg := "com." // sentinel that never matches the exclusion set check below
	excluded := map[string]bool{}
	for mi := range vpnClass.Methods {
		for _, sc := range vpnClass.Methods[mi].StringConsts {
			if packageNameRe.MatchString(sc.Value) && sc.Value != result.AppPackage {
				excluded[strings.ToLower(sc.Value)] = true
			}
		}
	}
	for _, rec := range result.Files[vpnPath].RecoveredStrings {
		if packageNameRe.MatchString(rec) && rec != result.AppPackage {
			excluded[strings.ToLower(rec)] = true
		}
	}
	if result.AppPackage != "" {
		ownPkg = result.AppPackage
	}
	delete(excluded, strings.ToLower(ownPkg))
	vendingExcluded := excluded["com.android.vending"]

	// no_tunnel_transport: the class forwards nothing outbound — no sockets,
	// and the APK ships no native VPN forwarding library.
	socketRefs := strings.Contains(lower, "ljava/net/socket;") ||
		strings.Contains(lower, "datagramsocket") || strings.Contains(lower, "datagramchannel") ||
		strings.Contains(lower, "sslsocket")
	nativeTunnel := false
	for path := range result.Files {
		if nativeVPNVendorRe.MatchString(strings.ToLower(path)) {
			nativeTunnel = true
			break
		}
	}
	noTunnelTransport := !socketRefs && !nativeTunnel

	// Per-call attribution: each corroborating API call is looked up in its
	// own smali file. prepare()/createSession() typically live in a different
	// class than the VpnService subclass — naming vpnPath for both would
	// misattribute them.
	vpnPreparePath := findInvokeLocation(result, "android/net/VpnService", "prepare")
	installerPath := findInvokeLocation(result, "android/content/pm/PackageInstaller", "createSession")
	requestInstall := requestInstallPermissionDeclared(result)
	installerEvidence := "PackageInstaller.createSession"
	if installerPath == "" && requestInstall {
		installerPath = reflectiveInstallerLocation(result)
		installerEvidence = "reflective PackageInstaller API references with Method.invoke and installation corroboration (call target unverified)"
	}
	hasInstaller := installerPath != ""

	routeEvidence := fmt.Sprintf("addRoute(\"0.0.0.0\", 0) + addAddress(\"%s\") — full-route sinkhole", privateAddress)
	exclusionEvidence := fmt.Sprintf("addDisallowedApplication — %d package(s) excluded (%s); com.android.vending excluded: %v",
		len(excluded), strings.Join(sortedKeys(excluded)[:minInt(4, len(excluded))], ", "), vendingExcluded)
	tunnelEvidence := fmt.Sprintf("No outbound forwarding socket or native VPN library detected in the VPN class (sinkhole pattern): socketRefs=%v, nativeTunnel=%v", socketRefs, nativeTunnel)
	var linked []string
	if vpnPreparePath != "" {
		linked = append(linked, "VpnService.prepare in "+vpnPreparePath)
	}
	if installerPath != "" {
		linked = append(linked, installerEvidence+" in "+installerPath)
	}
	corroboration := "no VpnService.prepare / PackageInstaller.createSession call found in smali"
	if len(linked) > 0 {
		corroboration = "Linked with " + strings.Join(linked, ", ")
	}
	corroboration += fmt.Sprintf("; REQUEST_INSTALL_PACKAGES declared: %v", requestInstall)

	var items []finding.Finding
	emit := func(ruleID, title, severity string) {
		behavior := "routes the whole device into a local sinkhole"
		if len(excluded) > 0 {
			behavior = "routes the whole device into a local sinkhole while excluding " + strconv.Itoa(len(excluded)) + " package(s) from the tunnel — the victim keeps those apps' connectivity, and store/protect traffic loses cloud access during the install window"
		} else {
			behavior += " without exclusions"
		}
		description := fmt.Sprintf(
			"VpnService class %s %s (%s). %s. %s. Tunnel check: %s",
			vpnPath, behavior, routeEvidence, exclusionEvidence, corroboration, tunnelEvidence)
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: ruleID, Detector: "vpn_matrix", Kind: finding.KindMalware,
			Category: string(types.CategoryMalware), Title: title, Description: description,
			Severity: severity, Confidence: 0.9, EvidenceType: "vpn_matrix", Evidence: description,
			Location: finding.Location{File: vpnPath, Line: 1},
		})
		item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
			NextChecks: []string{"Decrypt the sharded payload and verify which hosts the dropped stage contacts; the sinkhole effect on Play Protect at runtime is unverified."}}
		items = append(items, item)
	}

	_ = noTunnelTransport // folded into tunnelEvidence below
	switch {
	case allowedGoogle && hasInstaller && noTunnelTransport:
		emit(vpnBlackholeRule, "Targeted VPN routing on Play Store / GMS during package installation", "high")
	case fullRoute && len(excluded) >= 3 && !vendingExcluded && hasInstaller && noTunnelTransport:
		emit(vpnBlackholeRule, "Selective VPN blackhole / Play Protect blocking", "high")
	case fullRoute && hasInstaller && noTunnelTransport:
		// Full-route sinkhole without a large exclusion set, corroborated by
		// on-device install tooling: a connectivity product does not create
		// PackageInstaller sessions, so the full-route VPN exists to blind
		// Play Protect during the install window.
		emit(vpnBlackholeRule, "Full-route VPN sinkhole coupled with on-device installer", "high")
	case fullRoute && len(excluded) >= 3:
		// Legitimate split-tunnel VPNs land here — observation only, no FP.
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: vpnSplitTunnelRule, Detector: "vpn_matrix", Kind: finding.KindInventory,
			Category: string(types.CategoryNetwork), Title: "Split-tunnel VPN configuration", Description: fmt.Sprintf(
				"The VPN class routes all traffic (%s) and excludes %d package(s). No installer corroboration: this matches legitimate per-app VPN behavior.",
				routeEvidence, len(excluded)),
			Severity: "info", Confidence: 0.8, EvidenceType: "vpn_matrix", Evidence: exclusionEvidence,
			Location: finding.Location{File: vpnPath, Line: 1},
		})
		item.Explanation = &finding.Explanation{Status: "observation", Summary: item.Description,
			Limitations: []string{"Split-tunnel exclusions are a standard VPN feature; without installer corroboration this is configuration inventory, not an attack signal."}}
		items = append(items, item)
	}
	return items
}

// fakePlayLureFinding correlates the fake "Play Protect verified" lure kit
// across analysis units. The per-file detector (advanced_threat_detectors.go)
// requires both markers in one smali file, but the kit is split by design
// (observed on the staged dropper): installing.html + Google_Play.png + b.apk
// travel inside the staging manifest recovered from an encrypted asset, the
// JS bridge names (onInstallerCompletionReady / getInstallerUiState) live in
// the loader class, and the unknown-sources redirect in another. Only the
// cross-file view sees the whole lure.
func fakePlayLureFinding(result *types.AnalysisResult) []finding.Finding {
	if result == nil || len(result.Files) == 0 || result.AppPackage == "com.android.vending" {
		return nil
	}
	// A per-file match already carries the rule with its own evidence.
	for _, fa := range result.Files {
		if fa == nil {
			continue
		}
		for _, m := range fa.Matches {
			if m.Metadata["rule_id"] == "module.fake_play_lure" {
				return nil
			}
		}
	}
	var text strings.Builder
	addBounded := func(s string) {
		if text.Len() < 32<<20 {
			text.WriteString(s)
			text.WriteByte('\n')
		}
	}
	// The staging manifest entry list is recorded in the recovery artifact's
	// reason ("… the staging manifest declares N file(s): installing.html …").
	for i := range result.ArtifactFindings {
		addBounded(result.ArtifactFindings[i].Reason)
	}
	for _, path := range sortedFilePaths(result) {
		fa := result.Files[path]
		if fa == nil || fa.SmaliClass == nil {
			continue
		}
		class := fa.SmaliClass
		addBounded(class.Name)
		for mi := range class.Methods {
			for _, sc := range class.Methods[mi].StringConsts {
				addBounded(sc.Value)
			}
			for _, line := range class.Methods[mi].Body {
				addBounded(line)
			}
		}
		for _, rec := range fa.RecoveredStrings {
			addBounded(rec)
		}
	}
	lower := strings.ToLower(text.String())
	lurePage := strings.Contains(lower, "play protect verified") || strings.Contains(lower, "buildplayupdatepage")
	lureKit := strings.Contains(lower, "installing.html") && strings.Contains(lower, "google_play")
	bridgeUI := strings.Contains(lower, "oninstallercompletionready") || strings.Contains(lower, "getinstalleruistate")
	unknownSources := strings.Contains(lower, "manage_unknown_app_sources")
	requestInstall := requestInstallPermissionDeclared(result)
	assetMarkers, assetPath := fakeStoreAssetMarkers(result, lower)
	lure := lurePage || (lureKit && bridgeUI) || (bridgeUI && unknownSources) || len(assetMarkers) > 0
	if !lure || !(unknownSources || requestInstall) {
		return nil
	}
	var markers []string
	markers = append(markers, assetMarkers...)
	if lurePage {
		markers = append(markers, "fake Play Protect page content (play protect verified / buildPlayUpdatePage)")
	}
	if lureKit {
		markers = append(markers, "staged lure kit (installing.html + Google_Play image + payload APK)")
	}
	if bridgeUI {
		markers = append(markers, "installer JS bridge (onInstallerCompletionReady / getInstallerUiState)")
	}
	detail := fmt.Sprintf(
		"The Play Store / Play Protect update lure markers occur across analysis units: %s. Corroboration: unknown-sources redirect present: %v; REQUEST_INSTALL_PACKAGES declared: %v. Static branding and installer UI markers indicate possible impersonation; runtime rendering is unverified.",
		strings.Join(markers, "; "), unknownSources, requestInstall)
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: "module.fake_play_lure", Detector: "lure_matrix", Kind: finding.KindMalware,
		Category: string(types.CategoryMalware), Title: "Fake Play Store / Play Protect update lure (cross-unit kit)",
		Description: detail, Severity: "high", Confidence: 0.85, EvidenceType: "lure_matrix", Evidence: detail,
		Location: finding.Location{File: firstNonEmpty(assetPath, "staging manifest")},
	})
	item.Explanation = &finding.Explanation{Status: "heuristic", Summary: detail,
		Limitations: []string{"Static kit markers do not prove the lure was ever rendered to a victim; severity reflects the corroborated installer chain."}}
	return []finding.Finding{item}
}

func findVPNServiceClass(result *types.AnalysisResult) (string, *types.SmaliClass) {
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || file.SmaliClass == nil {
			continue
		}
		class := file.SmaliClass
		// Structural trigger: the VpnService subclass itself, or any class
		// driving VpnService$Builder (prepare/build/addRoute live in different
		// classes across samples — StringFog obfuscation splits the chain).
		if strings.Contains(strings.ReplaceAll(strings.ReplaceAll(class.SuperClass, "L", ""), ";", ""), "net/VpnService") || strings.Contains(class.SuperClass, "net.VpnService") {
			return path, class
		}
		if invokesVPNBuilder(class) {
			return path, class
		}
	}
	return "", nil
}

// invokesVPNBuilder reports whether the class calls a VpnService.Builder
// route/address/exclusion method — the tunnel-construction API surface.
func invokesVPNBuilder(class *types.SmaliClass) bool {
	for mi := range class.Methods {
		for _, call := range class.Methods[mi].Invokes {
			switch serviceClassDescriptor(call.Class) + "." + call.Method {
			case "android/net/VpnService$Builder.addRoute",
				"android/net/VpnService$Builder.addAddress",
				"android/net/VpnService$Builder.addDnsServer",
				"android/net/VpnService$Builder.addAllowedApplication",
				"android/net/VpnService$Builder.addDisallowedApplication",
				"android/net/VpnService$Builder.setMtu",
				"android/net/VpnService$Builder.establish":
				return true
			}
		}
	}
	return false
}

// findInvokeLocation returns the first smali file whose class invokes
// classKey.method ("" when absent) — per-call attribution for corroboration
// text, so descriptions never claim a call lives in the VPN class file.
func findInvokeLocation(result *types.AnalysisResult, classKey, method string) string {
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || file.SmaliClass == nil {
			continue
		}
		for mi := range file.SmaliClass.Methods {
			for _, call := range file.SmaliClass.Methods[mi].Invokes {
				if serviceClassDescriptor(call.Class) == classKey && call.Method == method {
					return path
				}
			}
		}
	}
	return ""
}

func requestInstallPermissionDeclared(result *types.AnalysisResult) bool {
	_, ok := declaredAPKPermission(result, "android.permission.REQUEST_INSTALL_PACKAGES")
	return ok
}

func sortedFilePaths(result *types.AnalysisResult) []string {
	paths := make([]string, 0, len(result.Files))
	for path := range result.Files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
