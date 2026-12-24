package pipeline

import (
	"slices"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

type bankingFindingAppender func(rule, title, desc, severity string, kind finding.Kind, witnesses ...[]bankingWitness)

func bankingCorrelatedFinding(rule, title, desc, severity string, kind finding.Kind, witnesses ...[]bankingWitness) *finding.Finding {
	var evidence []bankingWitness
	for _, group := range witnesses {
		evidence = append(evidence, group...)
	}
	if len(evidence) == 0 {
		return nil
	}
	item := finding.FromLegacy(finding.LegacyInput{RuleID: rule, Detector: "android_banking_correlation", Kind: kind,
		Category: string(types.CategoryBankingThreat), Title: title, Description: desc, Severity: severity,
		Confidence: .82, EvidenceType: "static_capability_correlation", Evidence: evidence[0].value, Location: evidence[0].location})
	for _, witness := range evidence[1:] {
		item.Evidence = append(item.Evidence, finding.NewEvidence("static_capability_correlation", "Supporting declaration or app call site", witness.value, witness.location))
		if !slices.Contains(item.Locations, witness.location) {
			item.Locations = append(item.Locations, witness.location)
		}
	}
	item.Explanation = &finding.Explanation{Status: "heuristic", Summary: desc,
		Limitations: []string{"Static co-presence does not establish a source-to-sink data flow, runtime permission grants, user consent, remote ownership or observed execution."},
		NextChecks:  []string{"Follow the listed app call sites and argument values; verify runtime grants and destination ownership."}}
	if kind == finding.KindInventory {
		item.Explanation.Status = "observation"
	}
	return &item
}

// Resource endpoints and application calls must belong to the same APK. The
// manifest controlling an inner application's risk context is that APK's own
// manifest; the installed wrapper cannot lend it boot or stealth declarations.
func appendFirebaseBankingFindings(add bankingFindingAppender, signals bankingCodeSignals, manifestEvidence []bankingWitness, masquerade, hidden, boot bool) {
	sensitive := len(signals.sms)+len(signals.notifications)+len(signals.identifiers) > 0
	if len(signals.endpoints) == 0 || len(signals.firebaseWrite) == 0 || !sensitive {
		return
	}
	severity, kind := "info", finding.KindInventory
	if masquerade || hidden && boot && len(signals.sms)+len(signals.notifications) > 0 {
		severity, kind = "high", finding.KindMalware
	}
	add("android.firebase.sensitive_data_channel", "Firebase Realtime Database writes with sensitive-data collection", "An app-specific Firebase Realtime Database endpoint co-occurs with app database-write call sites and SMS, notification or device/SIM collection APIs. This is a possible exfiltration channel requiring source-to-sink review. Firebase configuration and SDK transport alone are not C2 evidence; legitimate backup and telemetry applications can share these APIs.", severity, kind,
		signals.endpoints, signals.firebaseWrite, signals.sms, signals.notifications, signals.identifiers)
	if len(signals.firebaseCommands) > 0 && (masquerade || hidden && boot) {
		add("android.firebase.possible_c2", "Possible Firebase database control channel", "App code registers Firebase database value/child listeners and writes to the database while sensitive collection and stealth/identity concerns are present. Review callbacks for operator-controlled commands. Callback registration does not establish that database values control dangerous actions.", "high", finding.KindMalware,
			signals.endpoints, signals.firebaseCommands, signals.firebaseWrite, manifestEvidence)
	}
}

func recoveredFirebaseBankingFindings(result *types.AnalysisResult) []finding.Finding {
	if result == nil {
		return nil
	}
	owners := recoveredManifestOwners(result)
	seen := make(map[string]bool)
	var out []finding.Finding
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || file.XMLData == nil || file.XMLData.ManifestSource == "" || file.XMLData.ManifestSourceTruncated || !isAndroidManifestPath(path) {
			continue
		}
		scope := manifestReachabilityScope(canonicalArtifactPath(result.TargetDir, path), file, owners)
		if scope == "outer" || seen[scope] {
			continue
		}
		manifest, err := bridgeDecodeManifest([]byte(file.XMLData.ManifestSource))
		if err != nil || manifest == nil {
			continue
		}
		seen[scope] = true
		signals := collectBankingCodeSignals(result, scope)
		manifestEvidence := []bankingWitness{{finding.Location{File: path, Line: 1}, "package=" + manifest.Package}}
		boot := false
		for _, receiver := range manifest.Receivers {
			if receiver.Enabled != nil && !*receiver.Enabled {
				continue
			}
			for _, filter := range receiver.IntentFilts {
				if slices.Contains(filter.Actions, "android.intent.action.BOOT_COMPLETED") || slices.Contains(filter.Actions, "android.intent.action.LOCKED_BOOT_COMPLETED") {
					boot = true
					manifestEvidence = append(manifestEvidence, bankingWitness{finding.Location{File: path}, "Boot receiver: " + receiver.Name})
				}
			}
		}
		// The identity helper expects its selected manifest at the canonical
		// root. This read-only view exposes only this stage's own label matches.
		identity := types.NewAnalysisResult("")
		identity.Files["AndroidManifest.xml"] = file
		masquerade := len(knownPackageImpersonationEvidence(identity, manifest)) > 0
		add := func(rule, title, desc, severity string, kind finding.Kind, witnesses ...[]bankingWitness) {
			if item := bankingCorrelatedFinding(rule, title, desc, severity, kind, witnesses...); item != nil {
				out = append(out, *item)
			}
		}
		appendFirebaseBankingFindings(add, signals, manifestEvidence, masquerade, !bankingManifestHasLauncher(manifest), boot)
	}
	return out
}
