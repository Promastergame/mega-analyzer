package pipeline

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// SHA-256 fingerprints of the certificates in AOSP's target/product/security.
// https://android.googlesource.com/platform/build/+/refs/heads/main/target/product/security/
var aospSigningCertificates = map[string]string{
	"c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8": "platform",
	"a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc": "testkey",
	"28bbfe4a7b97e74681dc55c2fbb6ccb8d6c74963733f6af6ae74d8c3a6e879fd": "shared",
	"465983f7791f2abeb43ea2cbdc7f21a8260b72bc08a55c839fc1a43bc741a81e": "media",
	"e1dbadce60dc080d15b58a014b0dcf9400e24de23fa00b287a5a982bfebda2ee": "networkstack",
}

// brandDNVendorRe and brandDNPlatformRe match subject DN components that
// name Google/Android platform identity. pkix.Name.String() renders L before
// O, so the two are matched independently.
var brandDNVendorRe = regexp.MustCompile(`(?i)O=Google`)

var brandDNPlatformRe = regexp.MustCompile(`(?i)L=Mountain View|OU=Android|CN=com_android_`)

func apkSigningFindings(result *types.AnalysisResult) []finding.Finding {
	out := nestedAPKIdentityFindings(result)
	if result.CodeRecovery != nil {
		for _, artifact := range result.CodeRecovery.Artifacts {
			if artifact.Kind == "apk" && artifact.APKSigning != nil && artifact.APKSigning.Unsigned {
				out = append(out, unsignedAPKFinding(artifact.Metadata["source_path"], false))
			}
		}
	}
	if result.Run == nil || result.Run.APKSigning == nil {
		return out
	}
	if result.Run.APKSigning.Unsigned {
		out = append(out, unsignedAPKFinding("AndroidManifest.xml", true))
	}
	out = append(out, brandMasqueradeFindings(result)...)
	verified := make(map[string]bool)
	for _, cert := range result.Run.APKSigning.Certificates {
		digest := strings.ToLower(cert.SHA256)
		if aospSigningCertificates[digest] != "" {
			verified[digest] = verified[digest] || cert.Verified
		}
	}
	digests := make([]string, 0, len(verified))
	for digest := range verified {
		digests = append(digests, digest)
	}
	sort.Strings(digests)
	for _, digest := range digests {
		key := aospSigningCertificates[digest]
		rule, title := "android.signing.public_aosp_certificate", "Public AOSP signing certificate: "+key
		description := "An APK signature block contains the public AOSP " + key + " certificate. The APK signature for this certificate was not verified."
		kind, severity, status := finding.KindInventory, "info", "observation"
		location := finding.Location{File: "META-INF"}
		installPermission := false
		if verified[digest] {
			location.File = "APK Signing Block"
			description = "The verified APK signature uses the public AOSP " + key + " key."
			if strings.HasPrefix(result.AppPackage, "com.google.android.") {
				rule, title = "android.signing.google_namespace_public_aosp", "Possible Google app impersonation"
				description += " The manifest uses the Google Android namespace: " + result.AppPackage + "."
				kind, severity, status = finding.KindMalware, "medium", "heuristic"
				if key == "platform" && declaresInstallPackages(result) {
					installPermission = true
					severity = "high"
					description += " The manifest also requests android.permission.INSTALL_PACKAGES."
				}
			} else if !isSystemPackageNamespace(result.AppPackage) {
				// A VALID signature made with a public AOSP key: anyone can
				// produce it, and repackaged malware commonly ships exactly
				// this identity. The signature proves nothing about the
				// publisher — that is the threat, so it leaves the INFO tier.
				kind, severity, status = finding.KindMalware, "medium", "heuristic"
				description += " Any build made with the unmodified AOSP tree shares this key, and repackaged applications or malware commonly ship it — the signature does not identify a publisher."
			}
		} else {
			// Unverified public AOSP key: the shipped certificate IS the public
			// key (sha256 match), and the matching signature was absent/invalid.
			// Anyone can sign with these keys, and repackaged malware commonly
			// ships them — that is a threat indicator, not a neutral fact, so
			// it must not sit at INFO with zero score contribution.
			kind, severity, status = finding.KindMalware, "medium", "heuristic"
			description += " Any build made with the unmodified AOSP tree shares this key, and repackaged applications or malware commonly ship it — the release was not produced through a private signing identity."
		}
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: rule, Detector: "apk_signing", Kind: kind, Category: string(types.CategoryMalware),
			Title: title, Description: description, Severity: severity, Confidence: 0.99,
			EvidenceType: "apk_signer_sha256", Evidence: digest, Location: location,
		})
		if kind == finding.KindMalware {
			loc := finding.Location{File: "AndroidManifest.xml"}
			item.Locations = append(item.Locations, loc)
			item.Evidence = append(item.Evidence, finding.NewEvidence("manifest_package", "Application ID", result.AppPackage, loc))
			if installPermission {
				item.Evidence = append(item.Evidence, finding.NewEvidence("manifest_permission", "Requested permission", "android.permission.INSTALL_PACKAGES", loc))
			}
		}
		item.Explanation = &finding.Explanation{Status: status, Summary: description,
			Limitations: []string{"The signing identity does not establish runtime behavior or privileges on a particular device."}}
		out = append(out, item)
	}
	return out
}

// brandMasqueradeFindings flags self-signed certificates whose subject DN
// dresses up as Google/Android platform identity (vendor string plus platform
// location/OU, or a com_android_* platform-service component name) while the
// SHA-256 fingerprint matches no public AOSP key. Such an identity is made by
// the APK author with keytool, not issued by Google — observed in a dropper
// presenting itself as the system NFC service. Legitimate apps never sign
// with a platform-impersonating DN; the AOSP-hash gate keeps the real public
// keys exempt.
func brandMasqueradeFindings(result *types.AnalysisResult) []finding.Finding {
	if result.Run == nil || result.Run.APKSigning == nil {
		return nil
	}
	var out []finding.Finding
	seen := make(map[string]bool)
	for _, cert := range result.Run.APKSigning.Certificates {
		digest := strings.ToLower(cert.SHA256)
		if digest == "" || seen[digest] {
			continue
		}
		if _, isPublicKey := aospSigningCertificates[digest]; isPublicKey {
			continue
		}
		subject := strings.TrimSpace(cert.Subject)
		if subject == "" {
			continue
		}
		if !(brandDNVendorRe.MatchString(subject) && brandDNPlatformRe.MatchString(subject)) &&
			!strings.Contains(strings.ToLower(subject), "cn=com_android_") {
			continue
		}
		seen[digest] = true
		description := "The APK is signed with a certificate whose subject DN impersonates Google/Android platform identity — subject: " +
			subject + " (SHA-256 " + digest + "). No Google or AOSP signing key matches this fingerprint, so the identity was generated by the APK author to pose as a system service; it carries no actual platform privilege."
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: "android.signing.brand_dn_masquerading", Detector: "apk_signing",
			Kind: finding.KindMalware, Category: string(types.CategoryMalware),
			Title:       "Self-signed certificate masquerading as Google/Android platform identity",
			Description: description, Severity: "high", Confidence: 0.9,
			EvidenceType: "apk_signer_subject", Evidence: subject,
			Location: finding.Location{File: "META-INF"},
		})
		item.Evidence = append(item.Evidence, finding.NewEvidence("apk_signer_sha256", "Signing certificate fingerprint", digest, finding.Location{File: "META-INF"}))
		item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
			Limitations: []string{"The DN text alone does not grant system privileges; the impersonation matters as deception context, not as an exploit."},
			NextChecks:  []string{"Compare the fingerprint against vendor signing keys for other samples of the same campaign."}}
		out = append(out, item)
	}
	return out
}

// isSystemPackageNamespace reports whether the package id belongs to a
// platform/system namespace where public AOSP keys are the expected signing
// identity (system images, AOSP packages).
func isSystemPackageNamespace(appPackage string) bool {
	for _, prefix := range []string{"com.android.", "android.", "com.google.android.", "com.googlecode.android.", "com.example.android."} {
		if strings.HasPrefix(appPackage, prefix) {
			return true
		}
	}
	return false
}

func declaresInstallPackages(result *types.AnalysisResult) bool {
	const permission = "android.permission.INSTALL_PACKAGES"
	for path, file := range result.Files {
		if file == nil || canonicalArtifactPath(result.TargetDir, path) != "AndroidManifest.xml" {
			continue
		}
		if file.XMLData != nil && slices.Contains(file.XMLData.Permissions, permission) {
			return true
		}
		for _, match := range file.Matches {
			if match.Category == types.CategoryManifestPermission && match.EvidenceType == "permission_declaration" && match.Pattern == permission {
				return true
			}
		}
	}
	return false
}
