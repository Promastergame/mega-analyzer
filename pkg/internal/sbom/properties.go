package sbom

import "strings"

// SDK version markers survive R8 class shrinking. Only an explicit artifactId
// or a recognized SDK client/file name establishes a dependency; an arbitrary
// application config with a version property is not dependency metadata.
func dependencyProperties(filename, text string) (Dependency, bool) {
	dep, ok, _ := inspectDependencyProperties(filename, text)
	return dep, ok
}

// The third return value distinguishes invalid dependency metadata from an
// unrelated application configuration, which must not create a spoof signal.
func inspectDependencyProperties(filename, text string) (Dependency, bool, bool) {
	if len(text) > maxMarkerMetadataBytes || !printableMetadata(text) {
		return Dependency{}, false, filename == "pom.properties" || sdkPropertiesFilename(filename)
	}
	values := parseDependencyProperties(text)
	if artifact, group := values["artifactId"], values["groupId"]; artifact != "" || group != "" || filename == "pom.properties" {
		version, valid := metadataVersion(values["version"])
		if !metadataCoordinate(group) || !metadataCoordinate(artifact) || !valid {
			return Dependency{}, false, true
		}
		return javaDependency(group, artifact, version), true, false
	}
	name := values["client"]
	if name == "" {
		name = strings.TrimSuffix(filename, ".properties")
	}
	var group string
	switch {
	case strings.HasPrefix(name, "firebase-"):
		group = "com.google.firebase"
	case strings.HasPrefix(name, "play-services-"):
		group = "com.google.android.gms"
	default:
		return Dependency{}, false, sdkPropertiesFilename(filename)
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return Dependency{}, false, true
		}
	}
	version := values["version"]
	if version == "" {
		version = values[name+"_client"]
	}
	if !sdkPropertyVersion(version) {
		return Dependency{}, false, true
	}
	if !metadataCoordinate(group) || !metadataCoordinate(name) {
		return Dependency{}, false, true
	}
	return javaDependency(group, name, version), true, false
}

func sdkPropertiesFilename(filename string) bool {
	return strings.HasPrefix(filename, "firebase-") || strings.HasPrefix(filename, "play-services-")
}

func sdkPropertyVersion(version string) bool {
	if version == "" || len(version) > maxVersionBytes || version[0] < '0' || version[0] > '9' {
		return false
	}
	for _, c := range version {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._+-", c)) {
			return false
		}
	}
	return true
}

// Android/Google version properties use Java's key=value format. Accept the
// equivalent ':' and whitespace separators and escaped delimiters as well.
func parseDependencyProperties(text string) map[string]string {
	values := map[string]string{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		for i := 0; i < len(line); i++ {
			if line[i] == '\\' {
				i++
				continue
			}
			if line[i] != '=' && line[i] != ':' && line[i] != ' ' && line[i] != '\t' {
				continue
			}
			key := unescapeDependencyProperty(strings.TrimSpace(line[:i]))
			value := strings.TrimLeft(line[i:], " \t")
			if len(value) > 0 && (value[0] == '=' || value[0] == ':') {
				value = value[1:]
			}
			values[key] = unescapeDependencyProperty(strings.TrimSpace(value))
			break
		}
	}
	return values
}

func unescapeDependencyProperty(value string) string {
	return strings.NewReplacer(`\:`, ":", `\=`, "=", `\ `, " ", `\\`, `\`).Replace(value)
}
