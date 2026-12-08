package pipeline

import (
	"path"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const nativeADBGrantID = "wireless_adb_secure_settings_grant"

// Scope by APK and ABI. An unrelated embedded APK or incompatible library
// copy cannot donate the SPAKE2 component or requested manifest permission.
func nativeADBPackageScope(root, source string) (manifest, abi string, ok bool) {
	member := canonicalArtifactPath(root, source)
	container := ""
	if at := strings.LastIndex(member, "!/"); at >= 0 {
		container, member = member[:at+2], member[at+2:]
	}
	parts := strings.Split(member, "/")
	if len(parts) != 3 || parts[0] != "lib" || parts[1] == "" || !strings.HasSuffix(parts[2], ".so") {
		return "", "", false
	}
	return container + "AndroidManifest.xml", parts[1], true
}

func androidNativeADBGrantFindings(result *types.AnalysisResult) []finding.Finding {
	if result == nil {
		return nil
	}
	type nativeWitness struct {
		file, manifest, abi string
		evidence            []finding.Evidence
	}
	var grants []nativeWitness
	spake := map[string]nativeWitness{}
	key := func(manifest, abi string) string { return manifest + "\x00" + abi }
	add := func(file, id string, evidence []finding.Evidence) {
		manifest, abi, ok := nativeADBPackageScope(result.TargetDir, file)
		if !ok {
			return
		}
		witness := nativeWitness{file, manifest, abi, evidence}
		if path.Base(strings.ReplaceAll(file, "\\", "/")) == "libspake2.so" || id == "spake2-component" {
			spake[key(manifest, abi)] = witness
		}
		if id == nativeADBGrantID {
			grants = append(grants, witness)
		}
	}
	for _, report := range result.MachineCodeReports {
		if report.Format != "elf" || report.Verdict == "parse-error" {
			continue
		}
		add(report.Target, "", nil)
		for _, item := range report.Findings {
			add(report.Target, strings.TrimPrefix(item.RuleID, "native."), item.EvidenceItems)
		}
	}
	for _, artifact := range result.ArtifactFindings {
		for _, stage := range artifact.Stages {
			id, native := strings.CutPrefix(stage, "native-id: ")
			if !native {
				continue
			}
			paths := append([]string{artifact.Path}, artifact.Paths...)
			for _, file := range paths {
				var evidence []finding.Evidence
				for _, ev := range artifact.Evidence {
					if canonicalArtifactPath(result.TargetDir, ev.Location.File) == canonicalArtifactPath(result.TargetDir, file) {
						evidence = append(evidence, ev)
					}
				}
				add(file, id, evidence)
			}
			break
		}
	}
	type permission struct {
		pkg string
		ev  finding.Evidence
	}
	manifests := map[string]permission{}
	for _, file := range sortedFilePaths(result) {
		fa := result.Files[file]
		if fa == nil || fa.XMLData == nil || fa.XMLData.ManifestSource == "" || fa.XMLData.ManifestSourceTruncated {
			continue
		}
		manifestPath := canonicalArtifactPath(result.TargetDir, file)
		if path.Base(manifestPath) != "AndroidManifest.xml" {
			continue
		}
		manifest, err := bridgeDecodeManifest([]byte(fa.XMLData.ManifestSource))
		if err != nil || manifest == nil || !slices.Contains(manifest.Permissions, "android.permission.WRITE_SECURE_SETTINGS") {
			continue
		}
		manifests[manifestPath] = permission{manifest.Package, finding.NewEvidence("manifest_permission", "Requested secure-settings permission in the owning APK", "android.permission.WRITE_SECURE_SETTINGS", finding.Location{File: file})}
	}
	var out []finding.Finding
	seen := map[string]bool{}
	for _, grant := range grants {
		perm, declared := manifests[grant.manifest]
		crypto, paired := spake[key(grant.manifest, grant.abi)]
		identity := canonicalArtifactPath(result.TargetDir, grant.file)
		if !declared || !paired || seen[identity] {
			continue
		}
		var command *finding.Evidence
		for i := range grant.evidence {
			if target, ok := apkloader.NativeADBSecureSettingsGrantTarget(grant.evidence[i].Snippet); ok &&
				(target == "%s" || target == "%1$s" || perm.pkg != "" && target == perm.pkg) {
				command = &grant.evidence[i]
				break
			}
		}
		if command == nil {
			continue
		}
		seen[identity] = true
		desc := "The same APK and ABI contain a SPAKE2 native component and an ELF with ADB pairing evidence plus a pm grant command for WRITE_SECURE_SETTINGS; the owning manifest requests that permission. This supports an on-device Wireless ADB grant capability that deserves review."
		item := finding.FromLegacy(finding.LegacyInput{RuleID: "native.wireless_adb_self_grant", Detector: "android_native_adb_correlation", Kind: finding.KindMalware,
			Category: string(types.CategoryMalware), Title: "Wireless ADB secure-settings grant capability", Description: desc, Severity: "high", Confidence: .9,
			EvidenceType: command.Type, Evidence: command.Snippet, Location: command.Location})
		item.Evidence = slices.Clone(grant.evidence)
		item.Evidence = append(item.Evidence, perm.ev, finding.NewEvidence("native_component", "SPAKE2 component in the same APK and ABI", "SPAKE2 native component: "+crypto.file, finding.Location{File: crypto.file}))
		item.Evidence = append(item.Evidence, crypto.evidence...)
		for _, ev := range item.Evidence {
			if !slices.Contains(item.Locations, ev.Location) {
				item.Locations = append(item.Locations, ev.Location)
			}
		}
		item.Explanation = &finding.Explanation{Status: "heuristic", Summary: desc, Limitations: []string{
			"Static symbols and command strings do not establish that the command is called or receives the app package when its target is a format placeholder.",
			"Wireless debugging availability, pairing approval, a successful permission grant and accessibility activation are not established. Legitimate ADB tools can implement the same capability.",
		}}
		out = append(out, item)
	}
	return finding.Dedupe(out)
}
