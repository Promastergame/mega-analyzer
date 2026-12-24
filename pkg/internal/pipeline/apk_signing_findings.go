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
var brandDNVendorRe = regexp.MustCompile(`(?i)(?:^|,)\s*O=Google`)

var brandDNPlatformRe = regexp.MustCompile(`(?i)(?:^|,)\s*(?:L=Mountain View|OU=Android|CN=com_android_)`)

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
		if source := result.Run.APKSigning.Source; source != "" {
			out = append(out, unsignedAPKFinding(source+"!/AndroidManifest.xml", false))
		} else {
			out = append(out, unsignedAPKFinding("AndroidManifest.xml", true))
		}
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

// dnHasComponent reports whether the rendered subject DN carries key=value
// as a whole RDN component (value compared case-insensitively, exact unless
// value ends in '*', in which case it is a prefix match).
func dnHasComponent(subject, key, value string) bool {
	re := regexp.MustCompile(`(?i)(?:^|,)\s*` + regexp.QuoteMeta(key) + `=([^,]*)`)
	for _, m := range re.FindAllStringSubmatch(subject, -1) {
		got := strings.TrimSpace(m[1])
		if strings.HasSuffix(value, "*") {
			if len(got) >= len(value)-1 && strings.EqualFold(got[:len(value)-1], value[:len(value)-1]) {
				return true
			}
			continue
		}
		if strings.EqualFold(got, value) {
			return true
		}
	}
	return false
}

// isStandardPlaySigningDN reports whether the subject is the DN Google Play
// App Signing generates by default for enrolled apps: CN=Android,
// OU=Android, O=Google Inc., L=Mountain View, ... with a unique SHA-256 per
// app. The DN text alone therefore proves nothing about who made the key —
// a genuine Play signing certificate and a self-signed copy look identical
// in the subject. ST/C are not required, only the four distinctive RDNs.
func isStandardPlaySigningDN(subject string) bool {
	return dnHasComponent(subject, "CN", "Android") &&
		dnHasComponent(subject, "OU", "Android") &&
		dnHasComponent(subject, "O", "Google*") &&
		dnHasComponent(subject, "L", "Mountain View")
}

func isComAndroidCN(subject string) bool {
	return dnHasComponent(subject, "CN", "com_android_*")
}

// isSystemImpersonationPackage reports the package namespaces a third-party
// app adopts only to pose as a platform/Google component.
func isSystemImpersonationPackage(appPackage string) bool {
	for _, prefix := range []string{"com.android.", "com.google.android.", "com.googlecode.android.", "android."} {
		if strings.HasPrefix(appPackage, prefix) {
			return true
		}
	}
	return false
}

var manifestSharedUserIDRe = regexp.MustCompile(`(?is)\bandroid:sharedUserId\s*=\s*"([^"]+)"`)

// manifestSharedUserID returns the manifest's android:sharedUserId value, if
// any, from the retained manifest source or the manifest_info match.
func manifestSharedUserID(result *types.AnalysisResult) string {
	for path, file := range result.Files {
		if file == nil || canonicalArtifactPath(result.TargetDir, path) != "AndroidManifest.xml" {
			continue
		}
		if file.XMLData != nil {
			if m := manifestSharedUserIDRe.FindStringSubmatch(file.XMLData.ManifestSource); len(m) == 2 && strings.TrimSpace(m[1]) != "" {
				return strings.TrimSpace(m[1])
			}
			for key, value := range file.XMLData.MetaData {
				if strings.EqualFold(key, "Shared user ID") && strings.TrimSpace(value) != "" {
					return strings.TrimSpace(value)
				}
			}
		}
		for _, match := range file.Matches {
			if match.Category == types.CategoryManifestInfo && strings.HasPrefix(strings.ToLower(strings.TrimSpace(match.Pattern)), "android.uid.") {
				return strings.TrimSpace(match.Pattern)
			}
		}
	}
	return ""
}

// brandMasqueradeFindings assesses certificates whose subject DN names
// Google/Android platform identity while the SHA-256 matches no public AOSP
// key. The exact default Google Play App Signing DN (CN=Android,
// OU=Android, O=Google Inc., L=Mountain View) is issued for ordinary Play
// apps, so by itself it is neutral inventory: raising HIGH/Malware on DN
// text alone would brand large numbers of legitimate Play releases. It
// escalates only with real system mimicry in the same APK — a system/Google
// package namespace, a reserved android.uid.* sharedUserId, or the
// privileged INSTALL_PACKAGES permission — or when the CN itself is a
// com_android_* platform-service name (never a legitimate developer DN;
// observed in a dropper presenting itself as the system NFC service).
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
		standardPlay := isStandardPlaySigningDN(subject)
		comAndroidCN := isComAndroidCN(subject)
		var mimicry []string
		systemPackage := result.AppPackage != "" && isSystemImpersonationPackage(result.AppPackage)
		if systemPackage {
			mimicry = append(mimicry, "package "+result.AppPackage+" is in a com.android.*/com.google.android.* system namespace")
		}
		sharedUserID := manifestSharedUserID(result)
		if sharedUserID != "" && strings.HasPrefix(strings.ToLower(sharedUserID), "android.uid.") {
			mimicry = append(mimicry, "manifest declares the reserved sharedUserId=\""+sharedUserID+"\"")
		}
		installPackages := declaresInstallPackages(result)
		if installPackages {
			mimicry = append(mimicry, "manifest requests the privileged android.permission.INSTALL_PACKAGES permission")
		}
		if !comAndroidCN && len(mimicry) == 0 {
			// DN text alone: the standard Play DN is issued to ordinary
			// Play apps (unique fingerprint each), and a self-signed copy
			// is indistinguishable by subject — neutral inventory.
			rule := "android.signing.brand_dn_masquerading"
			title := "Google-like certificate subject DN without system impersonation context"
			confidence := 0.6
			description := "The signing certificate subject names Google/Android platform identity — subject: " + subject +
				" (SHA-256 " + digest + "). This APK shows no accompanying system mimicry (no com.android.*/com.google.android.* package, no android.uid.* sharedUserId, no INSTALL_PACKAGES request), so the DN alone is recorded as inventory rather than masquerading: DN text does not by itself prove who generated the key."
			if standardPlay {
				rule = "android.signing.play_app_signing_dn"
				title = "Standard Google Play App Signing subject DN (or self-signed copy)"
				confidence = 0.85
				description = "The signing certificate subject matches the default DN generated by Google Play App Signing (CN=Android, OU=Android, O=Google Inc., L=Mountain View) — subject: " + subject +
					" (SHA-256 " + digest + "). Play enrollment issues this DN with a unique fingerprint per app, and the same subject text can be produced by a self-signed key, so the DN alone cannot distinguish a genuine Play signing certificate from a copy. No system-package namespace, reserved android.uid.* sharedUserId, or INSTALL_PACKAGES request accompanies it in this APK, so it is neutral signing inventory, not impersonation evidence."
			}
			item := finding.FromLegacy(finding.LegacyInput{
				RuleID: rule, Detector: "apk_signing",
				Kind: finding.KindInventory, Category: string(types.CategoryMalware),
				Title:       title,
				Description: description, Severity: "info", Confidence: confidence,
				EvidenceType: "apk_signer_subject", Evidence: subject,
				Location: finding.Location{File: "META-INF"},
			})
			item.Evidence = append(item.Evidence, finding.NewEvidence("apk_signer_sha256", "Signing certificate fingerprint", digest, finding.Location{File: "META-INF"}))
			item.Explanation = &finding.Explanation{Status: "observation", Summary: description,
				Limitations: []string{"The subject DN does not establish who generated the signing key or whether Google Play issued this certificate; the unique SHA-256 fingerprint is the per-app identity, not the DN text."}}
			out = append(out, item)
			continue
		}
		contextText := strings.Join(mimicry, "; ")
		if contextText == "" {
			contextText = "the CN is a com_android_* platform-service name, which is never a legitimate developer identity"
		}
		description := "The APK is signed with a certificate whose subject DN names Google/Android platform identity — subject: " +
			subject + " (SHA-256 " + digest + "). No Google or AOSP signing key matches this fingerprint, and the same APK also poses as a system component (" + contextText + "). That combination — not the DN alone — is treated as masquerading; the identity carries no actual platform privilege."
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: "android.signing.brand_dn_masquerading", Detector: "apk_signing",
			Kind: finding.KindMalware, Category: string(types.CategoryMalware),
			Title:       "Self-signed certificate masquerading as Google/Android platform identity",
			Description: description, Severity: "high", Confidence: 0.9,
			EvidenceType: "apk_signer_subject", Evidence: subject,
			Location: finding.Location{File: "META-INF"},
		})
		item.Evidence = append(item.Evidence, finding.NewEvidence("apk_signer_sha256", "Signing certificate fingerprint", digest, finding.Location{File: "META-INF"}))
		manifestLoc := finding.Location{File: "AndroidManifest.xml"}
		if systemPackage {
			item.Evidence = append(item.Evidence, finding.NewEvidence("manifest_package", "Application ID", result.AppPackage, manifestLoc))
		}
		if sharedUserID != "" && strings.HasPrefix(strings.ToLower(sharedUserID), "android.uid.") {
			item.Evidence = append(item.Evidence, finding.NewEvidence("manifest_shared_user_id", "Manifest sharedUserId", sharedUserID, manifestLoc))
		}
		if installPackages {
			item.Evidence = append(item.Evidence, finding.NewEvidence("manifest_permission", "Requested permission", "android.permission.INSTALL_PACKAGES", manifestLoc))
		}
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
