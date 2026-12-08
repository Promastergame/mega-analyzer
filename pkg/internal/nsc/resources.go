package nsc

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/boundedfile"
)

// locateManifestPolicy distinguishes a missing reference from an unresolved
// reference. A named but unrelated NSC resource must not replace the selected
// application policy merely because its filename resembles the conventional
// name. Legacy source-folder audits without a reference retain their fallback.
func locateManifestPolicy(directory string) (selected string, declared bool) {
	manifest := LocateManifest(directory)
	if manifest == "" {
		return "", false
	}
	data, err := boundedfile.ReadFile(manifest, 8<<20)
	if err != nil {
		return "", false
	}
	if axml.IsBinaryXML(data) {
		text, err := axml.Render(data)
		if err != nil {
			return "", false
		}
		data = []byte(text)
	}
	ref, _ := ManifestPolicy(data)
	if ref == "" {
		return "", ReadManifestSignals(manifest).Found
	}
	root := filepath.Dir(manifest)
	var table *axml.ResourceTable
	if data, err := boundedfile.ReadFile(filepath.Join(root, "resources.arsc.json"), 64<<20); err == nil {
		_ = json.Unmarshal(data, &table)
	}
	if table == nil {
		if data, err := boundedfile.ReadFile(filepath.Join(root, "resources.arsc"), 256<<20); err == nil {
			table, _ = axml.ParseARSC(data)
		}
	}
	for _, name := range ResolveResourcePaths(ref, table) {
		candidate := filepath.Join(root, filepath.FromSlash(name))
		if isNetworkPolicyResource(candidate) {
			return candidate, true
		}
	}
	visited := 0
	_ = filepath.WalkDir(filepath.Join(root, "res"), func(name string, entry fs.DirEntry, err error) error {
		visited++
		if visited > maxLocateWalkEntries {
			return fs.SkipAll
		}
		if err != nil || entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, name)
		if err == nil && ConventionalPolicyPath(ref, filepath.ToSlash(rel)) && isNetworkPolicyResource(name) {
			selected = name
			return fs.SkipAll
		}
		return nil
	})
	return selected, true
}

func isNetworkPolicyResource(name string) bool {
	data, err := boundedfile.ReadFile(name, 1<<20)
	if err != nil {
		return false
	}
	if axml.IsBinaryXML(data) {
		text, err := axml.Render(data)
		if err != nil {
			return false
		}
		data = []byte(text)
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	for {
		token, err := d.Token()
		if err != nil {
			return false
		}
		if start, ok := token.(xml.StartElement); ok {
			return start.Name.Local == "network-security-config" && start.Name.Space == ""
		}
	}
}

// ManifestPolicy returns the application's network security resource reference
// and debug flag from decoded XML. Resource resolution is shared by the core
// pipeline and the standalone NSC audit.
func ManifestPolicy(data []byte) (ref string, debuggable bool) {
	d := xml.NewDecoder(bytes.NewReader(data))
	for count := 0; count < 100000; count++ {
		token, err := d.Token()
		if err != nil {
			return
		}
		if start, ok := token.(xml.StartElement); ok && start.Name.Local == "application" && start.Name.Space == "" {
			for _, attr := range start.Attr {
				if attr.Name.Space != "http://schemas.android.com/apk/res/android" {
					continue
				}
				switch attr.Name.Local {
				case "networkSecurityConfig":
					ref = strings.TrimSpace(attr.Value)
				case "debuggable":
					debuggable = attr.Value == "true"
				}
			}
			return
		}
	}
	return
}

func ResolveResourcePaths(ref string, table *axml.ResourceTable) []string {
	var out []string
	seen := map[string]bool{}
	var resolve func(string, int)
	resolve = func(value string, depth int) {
		if depth > 16 || seen[value] {
			return
		}
		seen[value] = true
		value = strings.ReplaceAll(value, "\\", "/")
		if strings.HasPrefix(value, "res/") && path.Clean(value) == value && strings.EqualFold(path.Ext(value), ".xml") {
			if !slices.Contains(out, value) {
				out = append(out, value)
			}
			return
		}
		if table == nil {
			return
		}
		var entry *axml.ResourceEntry
		if id, err := strconv.ParseUint(strings.TrimPrefix(value, "@"), 0, 32); err == nil {
			entry = table.ResolveID(uint32(id))
		} else {
			name := strings.TrimPrefix(value, "@")
			packageName := ""
			if prefix, rest, ok := strings.Cut(name, ":"); ok {
				packageName, name = prefix, rest
			}
			typ, key, ok := strings.Cut(name, "/")
			if !ok {
				return
			}
			for pi := range table.Packages {
				pkg := &table.Packages[pi]
				if packageName != "" && pkg.Name != packageName {
					continue
				}
				for ti := range pkg.Types {
					if pkg.Types[ti].Name != typ {
						continue
					}
					for ei := range pkg.Types[ti].Entries {
						candidate := &pkg.Types[ti].Entries[ei]
						if candidate.Name == key {
							entry = candidate
						}
					}
				}
			}
		}
		if entry != nil {
			values := slices.Clone(entry.Values)
			// Keep the default policy first for the standalone audit. The core
			// pipeline inspects every variant; lexical filename order carries
			// no Android configuration precedence after resource obfuscation.
			slices.SortStableFunc(values, func(a, b axml.ConfigValue) int {
				defaultA := a.Config == "" || a.Config == "default"
				defaultB := b.Config == "" || b.Config == "default"
				if defaultA && !defaultB {
					return -1
				}
				if defaultB && !defaultA {
					return 1
				}
				return 0
			})
			for _, config := range values {
				resolve(config.Value, depth+1)
			}
		}
	}
	resolve(ref, 0)
	return out
}

func ConventionalPolicyPath(ref, name string) bool {
	ref = strings.TrimPrefix(ref, "@")
	if _, rest, ok := strings.Cut(ref, ":"); ok {
		ref = rest
	}
	parts := strings.Split(name, "/")
	return strings.HasPrefix(ref, "xml/") && len(parts) == 3 && parts[0] == "res" &&
		(parts[1] == "xml" || strings.HasPrefix(parts[1], "xml-")) && parts[2] == strings.TrimPrefix(ref, "xml/")+".xml"
}
