package networkrefs

import (
	"net"
	"strings"
)

// IsDeclaredVersionAddress recognizes a bare dotted version only when its
// declaration names it as such. A URL, host:port, or unrelated BuildConfig
// field still carries independent address evidence.
func IsDeclaredVersionAddress(declaration, value string) bool {
	return isVersionDeclaration(declaration) && net.ParseIP(strings.TrimSpace(value)).To4() != nil
}

// IsVersionKeyLiteral reports whether a string constant is a metadata key
// naming a version slot ("sdkVersion", "SDK_VERSION", ...), as used by
// JSONObject.put-style SDK telemetry right before the version value.
func IsVersionKeyLiteral(value string) bool {
	normalized := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		}
		return -1
	}, strings.TrimSpace(value))
	switch normalized {
	case "version", "versionname", "sdkversion", "sdkversionname", "libraryversion", "libraryversionname", "buildversion", "buildversionname", "adapterversion", "adapterversionname":
		return true
	}
	return false
}

func isVersionDeclaration(declaration string) bool {
	name := strings.ToLower(strings.TrimSpace(declaration))
	name, _, _ = strings.Cut(name, "(")
	name = strings.ReplaceAll(name, "_", "")
	name = strings.TrimPrefix(name, "get")
	switch name {
	case "version", "versionname", "sdkversion", "sdkversionname", "libraryversion", "libraryversionname", "buildversion", "buildversionname", "adapterversion", "adapterversionname":
		return true
	}
	return false
}
