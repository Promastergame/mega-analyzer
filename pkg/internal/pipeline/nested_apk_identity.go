package pipeline

import (
	"fmt"
	"sort"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func unsignedAPKFinding(source string, outer bool) finding.Finding {
	description := "No v1 signature material or v2/v3 APK Signing Block was found in this APK. A detached v4 signature cannot replace the required APK signature."
	if outer {
		description = "The outer APK is unsigned. " + description
	}
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: "android.signing.unsigned_apk", Detector: "apk_signing", Kind: finding.KindVulnerability,
		Category: string(types.CategoryResourceIntegrity), Title: "Unsigned APK", Description: description,
		Severity: "medium", Confidence: 0.99, EvidenceType: "apk_signing_absent",
		Evidence: "No v1/v2/v3 signing material", Location: finding.Location{File: source},
	})
	item.Explanation = &finding.Explanation{Status: "confirmed_static", Summary: description,
		Limitations: []string{"Absence of signing is an integrity issue and does not by itself establish malicious behavior."}}
	return item
}

// Compare identities only for a recovered APK and its actual parent. Merely
// finding a different package string in code is not a container mismatch.
func nestedAPKIdentityFindings(result *types.AnalysisResult) []finding.Finding {
	if result.CodeRecovery == nil {
		return nil
	}
	artifacts := append([]types.RecoveredArtifact(nil), result.CodeRecovery.Artifacts...)
	sort.SliceStable(artifacts, func(i, j int) bool {
		return artifacts[i].Metadata["source_path"] < artifacts[j].Metadata["source_path"]
	})
	byHash := make(map[string]types.RecoveredArtifact)
	for _, artifact := range artifacts {
		if artifact.Kind == "apk" {
			byHash[artifact.SHA256] = artifact
		}
	}
	packageAt := func(artifact types.RecoveredArtifact) (string, string) {
		// Recovered files may use the saved SHA path while the artifact keeps
		// its original source as provenance. Resolve only this APK's exact
		// manifest, never a descendant found by a prefix search.
		for _, source := range []string{artifact.Metadata["source_path"], "recovered_code/" + artifact.SHA256 + ".apk"} {
			manifestPath := source + "!/AndroidManifest.xml"
			file := result.Files[manifestPath]
			if file == nil || file.XMLData == nil {
				continue
			}
			if pkg := extractManifestPackage([]byte(file.XMLData.ManifestSource)); pkg != "" {
				return pkg, manifestPath
			}
		}
		return "", ""
	}
	var out []finding.Finding
	for _, artifact := range artifacts {
		if artifact.Kind != "apk" {
			continue
		}
		source := artifact.Metadata["source_path"]
		nestedPackage, nestedManifest := packageAt(artifact)
		parentPackage, parentSource := result.AppPackage, "AndroidManifest.xml"
		if parentHash := artifact.Metadata["parent_sha256"]; parentHash != "" {
			parent, ok := byHash[parentHash]
			if !ok {
				continue // a recovered DEX does not establish a parent APK identity
			}
			parentPackage, parentSource = packageAt(parent)
		}
		if parentPackage == "" || nestedPackage == "" || parentPackage == nestedPackage {
			continue
		}
		description := fmt.Sprintf("The APK %s embeds a separate APK at %s with package %s. The parent and nested manifest identities differ; the nested application remains a separate container.", parentPackage, source, nestedPackage)
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: "android.container.nested_identity_mismatch", Detector: "apk_container", Kind: finding.KindMalware,
			Category: string(types.CategoryMalware), Title: "Nested APK identity mismatch / possible dropper",
			Description: description, Severity: "medium", Confidence: 0.95,
			EvidenceType: "nested_apk_identity", Evidence: parentPackage + " -> " + nestedPackage,
			Location: finding.Location{File: nestedManifest},
		})
		item.Evidence = append(item.Evidence, finding.NewEvidence("manifest_package", "Parent application ID", parentPackage, finding.Location{File: parentSource}))
		item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
			Limitations: []string{"Bundling another application does not prove it is installed or executed. Legitimate installers may bundle APKs with different package IDs."},
			NextChecks:  []string{"Check whether the outer code installs or loads the nested APK."}}
		out = append(out, item)
	}
	return out
}
