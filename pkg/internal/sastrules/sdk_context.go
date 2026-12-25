package sastrules

import (
	"mega-analyzer/pkg/internal/filter"
	"strings"
)

var sastSourceFilter = filter.NewFilter()

// Reading signatures is normal verification. A spoofing claim additionally
// needs a replacement proxy or fake signature; library ownership alone never
// exempts code that actually installs that replacement.
func sastObservationReason(m Match, data []byte) string {
	if m.RuleID == integrityVerifierRuleID {
		code := string(data)
		if strings.Contains(code, "GoogleSignatureVerifier") &&
			(strings.Contains(code, "com.google.android.gms") || strings.Contains(code, "com/google/android/gms/") ||
				strings.Contains(code, "android@android.com") || strings.Contains(code, "Landroid/content/pm/PackageManager;->getPackageInfo(")) {
			return "Signature verification references consistent with Google Play Services; no bypass established"
		}
		return "Signature or integrity API reference; no bypass established"
	}
	if m.RuleID == "dex_hidden_api_bypass" {
		return "Hidden API access/bypass primitive; API references alone do not establish malicious behavior. Correlate with signature replacement or other tampering evidence."
	}
	if m.RuleID == "dex_dynamic_code_load" {
		// A PathClassLoader/DexClassLoader subclass constructor calling
		// super(...) with a computed path is the standard delegate
		// classloader idiom (e.g. Play Services DynamiteModule loaders,
		// R8-renamed to bare classes like RJ0 in classesN.dex). Without
		// a shared-storage literal the sastrules regex cannot establish
		// an untrusted DEX source, so this stays an observation and
		// must not hold the Malware score hostage as a lone HIGH.
		lower := strings.ToLower(string(data))
		subclass := strings.Contains(lower, ".super ldalvik/system/pathclassloader;") ||
			strings.Contains(lower, ".super ldalvik/system/dexclassloader;") ||
			strings.Contains(lower, ".super ldalvik/system/inmemorydexclassloader;")
		dynamite := strings.Contains(lower, "dynamitemodule") || strings.Contains(lower, "com/google/android/gms/dynamite/")
		external := strings.Contains(lower, "/sdcard") || strings.Contains(lower, "/storage/emulated") || strings.Contains(lower, "mnt/sdcard")
		if (subclass || dynamite) && !external {
			return "Loader subclass constructor (delegate classloader, e.g. Play Services DynamiteModule); no shared-storage DEX path is established by this reference alone"
		}
	}
	if m.RuleID == "dex_signature_spoof_proxy" {
		code := string(data)
		proxy := strings.Contains(code, "newProxyInstance") &&
			(strings.Contains(code, "IPackageManager") || strings.Contains(code, "sPackageManager"))
		fake := strings.Contains(code, "fakeSignature") || strings.Contains(code, "fake_signature")
		if !proxy && !fake {
			return "Signature lookup/verification API inventory; no PackageManager replacement proxy or fake-signature evidence"
		}
	}
	return ""
}

// SDK primitives and API inventories do not prove that the application
// bypasses integrity or uses the primitive to protect sensitive app data.
// Concrete TLS/WebView misconfigurations and secrets are deliberately kept.
func sdkContextOnly(m Match) bool {
	switch m.RuleID {
	case "dex_integrity_verifier_tamper", "dex_dynamic_code_load", "dex_native_license_bridge",
		"android_insecure_random", "android_weak_hash", "android_weak_ciphers",
		"android_md5", "android_sha1", "android_aes_ecb", "android_aws_ecb_default",
		"android_rsa_no_oaep", "cbc_padding_oracle", "android_ip_disclosure":
		path := strings.ReplaceAll(m.File, "\\", "/")
		if i := strings.LastIndex(path, "!/"); i >= 0 {
			path = path[i+2:]
		}
		return sastSourceFilter.ClassifyForPipeline(filter.CanonicalSmaliPath(path)).IsLibrary
	}
	return false
}
