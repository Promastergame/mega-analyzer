package pipeline

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const (
	apkArchiveAnomaliesRule = "android.archive.extraction_anomalies"
	apkHighEntropyAssetRule = "android.asset.high_entropy"
	apkAssetInstallerRule   = "android.profile.encrypted_asset_installer"
)

func apkAssetEntropyFindings(result *types.AnalysisResult) []finding.Finding {
	if result.CodeRecovery == nil {
		return nil
	}
	var items []finding.Finding
	cluster := 0
	var clusterNames []string
	for _, asset := range result.CodeRecovery.HighEntropyAssets {
		// "Large" is a size claim: reserve it for megabyte-scale assets.
		// Sharded payload chunks (213–1794 bytes on the real sample) are
		// covered by the opaque-cluster finding below instead of wearing a
		// misleading title.
		if asset.Size >= 1<<20 {
			description := fmt.Sprintf("Opaque asset of %d bytes. Minimum Shannon entropy across three samples (%d bytes total): %.3f bits/byte.",
				asset.Size, asset.SampleBytes, asset.MinEntropy)
			item := finding.FromLegacy(finding.LegacyInput{
				RuleID: apkHighEntropyAssetRule, Detector: "apk_asset_inventory", Kind: finding.KindInventory,
				Category: string(types.CategoryEncryptedData), Title: "Large high-entropy asset", Description: description,
				Severity: "info", Confidence: 0.99, EvidenceType: "asset_entropy_sample", Evidence: description,
				Location: finding.Location{File: asset.Path},
			})
			item.Explanation = &finding.Explanation{Status: "observation", Summary: description,
				Limitations: []string{"Compressed data and other opaque formats can also have high entropy. The sample does not identify a file format or executable payload."}}
			items = append(items, item)
		}
		// Opaque asset cluster: loaders split the payload across many small
		// random-named files to slip under whole-file size thresholds.
		if strings.HasPrefix(asset.Path, "assets/") && path.Ext(asset.Path) == "" && asset.MinEntropy >= 7.0 {
			cluster++
			if len(clusterNames) < 5 {
				clusterNames = append(clusterNames, fmt.Sprintf("%s (%d bytes, %.2f)", asset.Path, asset.Size, asset.MinEntropy))
			}
		}
	}
	if cluster >= 5 && hasPairIPLibrary(result) {
		// Google Pairip ships protected bytecode as exactly this shape:
		// many small random-named extensionless assets/*. The presence of
		// the Pairip runtime library reclassifies the cluster from a
		// payload-sharding dropper signal to protection inventory.
		description := fmt.Sprintf("%d extensionless assets under assets/ carry high entropy (> 7.0 bits/byte): %s. libpairipcore.so is present, so this cluster matches Google Play Pairip protected-bytecode assets rather than payload sharding.",
			cluster, strings.Join(clusterNames, "; "))
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: "android.asset.pairip_cluster", Detector: "apk_asset_inventory", Kind: finding.KindInventory,
			Category: string(types.CategoryEncryptedData), Title: "Google Pairip protection asset cluster", Description: description,
			Severity: "info", Confidence: 0.8, EvidenceType: "asset_entropy_cluster", Evidence: description,
			Location: finding.Location{File: "assets"},
		})
		item.Explanation = &finding.Explanation{Status: "observation", Summary: description,
			Limitations: []string{"Pairip asset presence does not prove the surrounding APK is unmodified; signing and license evidence are assessed separately."}}
		items = append(items, item)
	} else if cluster >= 5 {
		description := fmt.Sprintf("%d opaque extensionless assets under assets/ carry high entropy (> 7.0 bits/byte): %s. Payload-sharding droppers cut an encrypted payload into small random-named chunks to bypass size-based triage.",
			cluster, strings.Join(clusterNames, "; "))
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: "android.asset.opaque_cluster", Detector: "apk_asset_inventory", Kind: finding.KindMalware,
			Category: string(types.CategoryMalware), Title: "Opaque high-entropy asset cluster", Description: description,
			Severity: "medium", Confidence: 0.8, EvidenceType: "asset_entropy_cluster", Evidence: description,
			Location: finding.Location{File: "assets"},
		})
		item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
			Limitations: []string{"High entropy alone does not identify the payload; cluster members may include legitimate encrypted resources."}}
		items = append(items, item)
	}
	return items
}

func encryptedAssetInstallerFinding(result *types.AnalysisResult, findings []finding.Finding) *finding.Finding {
	if result.AppPackage == "" || result.CodeRecovery == nil || len(result.CodeRecovery.HighEntropyAssets) == 0 {
		return nil
	}
	var asset, archive finding.Finding
	var assetSize int64
	var assetPath string
	for _, sample := range result.CodeRecovery.HighEntropyAssets {
		if sample.Size > assetSize {
			assetSize, assetPath = sample.Size, sample.Path
		}
	}
	for _, item := range findings {
		switch {
		case item.RuleID == apkHighEntropyAssetRule && firstProfileFile(item) == assetPath:
			asset = item
		case item.RuleID == apkArchiveAnomaliesRule:
			archive = item
		}
	}
	const installPermission = "android.permission.REQUEST_INSTALL_PACKAGES"
	permission, declared := declaredAPKPermission(result, installPermission)
	if !declared || asset.Fingerprint == "" {
		return nil
	}
	var paths []string
	namespace := strings.ReplaceAll(result.AppPackage, ".", "/") + "/"
	for path, file := range result.Files {
		if file != nil && file.SmaliClass != nil && !file.IsLibrary &&
			strings.HasPrefix(serviceClassDescriptor(file.SmaliClass.Name), namespace) {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	for _, path := range paths {
		class := result.Files[path].SmaliClass
		owner := serviceClassDescriptor(class.Name)
		var vpn finding.Evidence
		readers, installers := make(map[string][]finding.Evidence), make(map[string][]finding.Evidence)
		for _, method := range class.Methods {
			var open, transform, create, write, commit finding.Evidence
			for _, call := range method.Invokes {
				evidence := func() finding.Evidence {
					return finding.NewEvidence("smali_api_call", "Android API call", call.FullSignature(),
						finding.Location{File: path, Line: call.Line, Class: class.Name, Method: method.Name})
				}
				switch serviceClassDescriptor(call.Class) + "." + call.Method {
				case "android/content/res/AssetManager.open":
					open = evidence()
				case "javax/crypto/Cipher.doFinal":
					transform = evidence()
				case "android/content/pm/PackageInstaller.createSession":
					create = evidence()
				case "android/content/pm/PackageInstaller$Session.openWrite":
					write = evidence()
				case "android/content/pm/PackageInstaller$Session.commit":
					commit = evidence()
				case "android/net/VpnService.prepare":
					vpn = evidence()
				}
			}
			key := method.Name + "(" + method.Params + ")" + method.ReturnType
			if open.Type != "" && transform.Type != "" {
				readers[key] = []finding.Evidence{open, transform}
			}
			if create.Type != "" && write.Type != "" && commit.Type != "" {
				installers[key] = []finding.Evidence{create, write, commit}
			}
		}
		if len(readers) == 0 || len(installers) == 0 || vpn.Type == "" && archive.Kind != finding.KindMalware {
			continue
		}
		for _, method := range class.Methods {
			key := method.Name + "(" + method.Params + ")" + method.ReturnType
			reader, installer := readers[key], installers[key]
			for _, call := range method.Invokes {
				if serviceClassDescriptor(call.Class) != owner {
					continue
				}
				target := call.Method + "(" + call.Params + ")" + call.ReturnType
				if len(reader) == 0 {
					reader = readers[target]
				}
				if len(installer) == 0 {
					installer = installers[target]
				}
			}
			if len(reader) == 0 || len(installer) == 0 {
				continue
			}
			location := finding.Location{File: path, Line: method.LineStart, Class: class.Name, Method: method.Name}
			const description = "The APK requests package installation and contains a large high-entropy asset. One method links asset reading and cryptography with package installer session APIs."
			item := finding.FromLegacy(finding.LegacyInput{
				RuleID: apkAssetInstallerRule, Detector: "apk_static_correlation", Kind: finding.KindMalware,
				Category: string(types.CategoryMalware), Title: "Possible encrypted APK dropper", Description: description,
				Severity: "high", Confidence: 0.9, EvidenceType: "smali_call_relationship", Evidence: description, Location: location,
			})
			item.Evidence = append(item.Evidence, permission)
			item.Evidence = append(item.Evidence, reader...)
			item.Evidence = append(item.Evidence, installer...)
			if vpn.Type != "" {
				item.Evidence = append(item.Evidence, vpn)
			}
			for _, support := range []finding.Finding{asset, archive} {
				if support.Fingerprint != "" {
					item.SupportingFindings = append(item.SupportingFindings, support.Fingerprint)
					item.Locations = append(item.Locations, support.Locations...)
					item.Evidence = append(item.Evidence, support.Evidence...)
				}
			}
			item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
				Limitations: []string{"The static call relationship leaves the asset-to-session byte flow, actual installation, and any effect of VPN setup on Play Protect unverified."}}
			return &item
		}
	}
	return nil
}

// hasPairIPLibrary reports whether any scanned file or artifact finding
// references Google's Pairip runtime (libpairipcore.so).
func hasPairIPLibrary(result *types.AnalysisResult) bool {
	if result == nil {
		return false
	}
	for p := range result.Files {
		if strings.Contains(strings.ToLower(p), "libpairipcore.so") {
			return true
		}
	}
	for _, a := range result.ArtifactFindings {
		if strings.Contains(strings.ToLower(a.Path), "libpairipcore.so") {
			return true
		}
	}
	return false
}

func declaredAPKPermission(result *types.AnalysisResult, name string) (finding.Evidence, bool) {
	for path, file := range result.Files {
		if file == nil || canonicalArtifactPath(result.TargetDir, path) != "AndroidManifest.xml" {
			continue
		}
		for _, match := range file.Matches {
			if match.EvidenceType == "permission_declaration" && match.Pattern == name {
				return finding.NewEvidence("manifest_permission", "Requested permission", name,
					finding.Location{File: "AndroidManifest.xml", Line: match.Line}), true
			}
		}
	}
	return finding.Evidence{}, false
}
