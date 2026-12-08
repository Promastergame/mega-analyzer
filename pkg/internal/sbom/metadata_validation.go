package sbom

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxMarkerMetadataBytes = 4 << 10
	maxCoordinateBytes     = 128
	maxVersionBytes        = 64
	maxRejectedNames       = 8
	maxRejectedNameBytes   = 160
)

// Dependency markers are text, even when their archive filenames look valid.
// Limit the format before parsing fields so binary data never becomes an SDK
// version, component title, package URL or report evidence.
func printableMetadata(text string) bool {
	if !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if r != '\r' && r != '\n' && r != '\t' && !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func metadataCoordinate(value string) bool {
	if value == "" || len(value) > maxCoordinateBytes {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Maven versions need not be semver: qualifiers, dynamic versions, properties
// and version ranges are legitimate. Keep those tokens without accepting
// arbitrary prose, line breaks or report markup as a version.
func metadataVersion(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maxMarkerMetadataBytes {
		return "", false
	}
	if strings.HasPrefix(value, "task '") && strings.HasSuffix(value, "' property 'version'") {
		task := strings.TrimSuffix(strings.TrimPrefix(value, "task '"), "' property 'version'")
		if task != "" {
			valid := true
			for _, c := range task {
				valid = valid && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-:", c))
			}
			if valid {
				return "dynamic", true
			}
		}
		return "", false
	}
	if len(value) > maxVersionBytes {
		return "", false
	}
	rangeVersion := (value[0] == '[' || value[0] == '(') && (value[len(value)-1] == ']' || value[len(value)-1] == ')')
	for _, c := range value {
		if c == ' ' && rangeVersion {
			continue
		}
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._+-[](),${}", c)) {
			return "", false
		}
	}
	if strings.HasPrefix(value, "task") {
		return "dynamic", true
	}
	return value, true
}

func rejectedMetadataName(name string) string {
	name = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, name)
	if len(name) > maxRejectedNameBytes {
		name = name[:maxRejectedNameBytes]
		for !utf8.ValidString(name) {
			name = name[:len(name)-1]
		}
	}
	return name
}
