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
