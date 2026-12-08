package finding

import (
	"path"
	"slices"
	"strings"
)

// GroupNativeABI leaves other findings untouched. In particular, callers that
// preserve separate source sites or un-fingerprinted imported findings must
// not run the general fingerprint deduplicator just to group native variants.
func GroupNativeABI(items []Finding) []Finding {
	var native []Finding
	aliases := make(map[string]string)
	for _, item := range items {
		grouped := nativeABIIdentity(item)
		if len(grouped.ABIs) == 0 {
			continue
		}
		native = append(native, grouped)
		if item.ID != "" {
			aliases[item.ID] = grouped.ID
		}
		if item.Fingerprint != "" {
			aliases[item.Fingerprint] = grouped.ID
		}
	}
	if len(native) == 0 {
		return items
	}
	result := make([]Finding, 0, len(items))
	for _, item := range items {
		if len(nativeABIIdentity(item).ABIs) == 0 {
			result = append(result, item)
		}
	}
	result = append(result, Dedupe(native)...)
	for i := range result {
		if len(result[i].SupportingFindings) == 0 {
			continue
		}
		refs := make([]string, 0, len(result[i].SupportingFindings))
		for _, ref := range result[i].SupportingFindings {
			if replacement, ok := aliases[ref]; ok {
				ref = replacement
			}
			if !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
		result[i].SupportingFindings = refs
	}
	return result
}

// NativeLibraryABI identifies ABI variants inside one archive/container. The
// container prefix prevents unrelated embedded APKs with equal basenames from
// being merged. Both path separators work regardless of the host OS.
func NativeLibraryABI(member string) (family, abi string) {
	parts := strings.Split(strings.ReplaceAll(member, "\\", "/"), "/")
	n := len(parts)
	if n < 3 || parts[n-3] != "lib" || !strings.HasSuffix(parts[n-1], ".so") {
		return "", ""
	}
	switch parts[n-2] {
	case "arm64-v8a", "armeabi-v7a", "armeabi", "x86", "x86_64", "riscv64", "mips", "mips64":
		return strings.Join(parts[:n-2], "/") + "/" + parts[n-1], parts[n-2]
	}
	return "", ""
}

func nativeABIIdentity(item Finding) Finding {
	if !strings.HasPrefix(item.RuleID, "native.") && !strings.HasPrefix(item.RuleID, "apkid.") && item.Category != "SUSPICIOUS_NATIVE_PAYLOAD" {
		return item
	}
	if len(item.Locations) == 0 {
		return item
	}
	family, abi := NativeLibraryABI(item.Locations[0].File)
	if abi == "" {
		return item
	}
	// A finding spanning different libraries is already a correlation; it
	// must retain that identity instead of being grouped under its first file.
	for _, location := range item.Locations {
		if other, _ := NativeLibraryABI(location.File); other != family {
			return item
		}
	}
	item.ABIs = append(slices.Clone(item.ABIs), abi)
	for _, location := range item.Locations[1:] {
		_, variant := NativeLibraryABI(location.File)
		item.ABIs = append(item.ABIs, variant)
	}
	item.ABIs = uniqueSortedStrings(item.ABIs)
	item.Fingerprint = Fingerprint(item.RuleID, Location{File: family}, "native ABI family: "+string(item.Kind))
	item.ID = item.Fingerprint
	return item
}

func uniqueSortedStrings(values []string) []string {
	slices.Sort(values)
	return slices.Compact(values)
}

func mergeNativeDescriptions(a, b string) string {
	var lines []string
	seen := make(map[string]bool)
	for _, text := range []string{a, b} {
		for _, line := range strings.Split(text, "\n") {
			if line != "" && !seen[line] {
				seen[line] = true
				lines = append(lines, line)
			}
		}
	}
	return strings.Join(lines, "\n")
}

// NativeLibraryLabel is the compact display identity; Locations and Evidence
// continue to retain every concrete archive path and architecture's evidence.
func NativeLibraryLabel(item Finding) string {
	if len(item.ABIs) == 0 || len(item.Locations) == 0 {
		return ""
	}
	return path.Base(strings.ReplaceAll(item.Locations[0].File, "\\", "/")) + " (" + strings.Join(item.ABIs, ", ") + ")"
}
