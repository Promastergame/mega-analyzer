package types

import "strings"

// NativeABIObservationFamily identifies the library family for string inventory.
// Actionable findings and architecture-dependent measurements keep their own identity.
func NativeABIObservationFamily(rule, member string) string {
	switch rule {
	case "native.network.rodata_reference", "native.crypto.transformation_reference", "native.tls.trust_manager_reference":
	default:
		if !strings.HasPrefix(rule, "native.rodata.") {
			return ""
		}
	}
	family, _ := AndroidLibraryABI(member)
	return family
}

// NativeABIObservationKey groups copies of the same inventory observation.
func (m Match) NativeABIObservationKey(file string) string {
	if m.IsCritical || m.Metadata["finding_kind"] != "inventory" {
		return ""
	}
	if m.File != "" {
		file = m.File
	}
	value := m.Pattern
	if len(m.Evidence) != 0 {
		value = m.Evidence[0].Snippet
		if m.Evidence[0].Type == "native_rodata_marker" {
			value = m.Metadata["rule_id"]
		}
	}
	rule := m.Metadata["rule_id"]
	if family := NativeABIObservationFamily(rule, file); family != "" && value != "" {
		return family + "\x00" + rule + "\x00" + value
	}
	return ""
}

// AndroidLibraryABI returns the archive-local family and ABI of a packaged
// native library. Containers stay part of its identity.
func AndroidLibraryABI(member string) (family, abi string) {
	parts := strings.Split(strings.ReplaceAll(member, "\\", "/"), "/")
	n := len(parts)
	if n < 3 || parts[n-3] != "lib" || !strings.HasSuffix(parts[n-1], ".so") {
		return "", ""
	}
	switch parts[n-2] {
	case "arm64-v8a", "armeabi-v7a", "armeabi", "x86", "x86_64", "riscv64", "mips", "mips64":
		return strings.Join(parts[:n-2], "/") + "/" + parts[n-1], parts[n-2]
	default:
		return "", ""
	}
}
