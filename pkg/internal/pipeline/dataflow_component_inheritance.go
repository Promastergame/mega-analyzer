package pipeline

import (
	"encoding/xml"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// Exported aliases expose the target Activity even if that Activity itself
// declares exported=false. The manifest model retains aliases as components;
// the targetActivity relation needs the namespace-aware source as well.
func addDataFlowAliasTargets(source, pkg string, components, exported map[string]struct{}) {
	d := xml.NewDecoder(strings.NewReader(source))
	for {
		token, err := d.Token()
		if err != nil {
			return
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Space != "" || start.Name.Local != "activity-alias" {
			continue
		}
		name, target := "", ""
		for _, attr := range start.Attr {
			if attr.Name.Space != androidServiceNamespace {
				continue
			}
			switch attr.Name.Local {
			case "name":
				name = attr.Value
			case "targetActivity":
				target = attr.Value
			}
		}
		if name == "" || target == "" || strings.HasPrefix(target, "@") {
			continue
		}
		if _, public := exported[manifestComponentName(pkg, name)]; !public {
			continue
		}
		class := serviceClassDescriptor(manifestComponentName(pkg, target))
		components[class] = struct{}{}
		exported[strings.ReplaceAll(class, "/", ".")] = struct{}{}
	}
}

// A lifecycle callback can be implemented by an undeclared base class. Attach
// each declared component's export state to its ancestors within the same APK.
// An exported descendant wins over private descendants: lack of an exported
// declaration for the base class alone cannot establish a private entry point.
func (p *Pipeline) inheritDataFlowComponentSets(sets map[string]scopedManifestComponentSet) {
	owners := recoveredManifestOwners(p.result)
	parents := map[string]map[string]string{}
	add := func(index map[string]*types.FileAnalysis) {
		for path, file := range index {
			if file == nil || file.SmaliClass == nil {
				continue
			}
			scope := manifestReachabilityScope(canonicalArtifactPath(p.result.TargetDir, path), file, owners)
			if parents[scope] == nil {
				parents[scope] = map[string]string{}
			}
			parents[scope][serviceClassDescriptor(file.SmaliClass.Name)] = serviceClassDescriptor(file.SmaliClass.SuperClass)
		}
	}
	add(p.androidCodeIndex)
	add(p.result.Files)
	for scope, set := range sets {
		// Snapshot declarations before adding ancestors. Otherwise a private
		// descendant processed first could mask a later exported descendant.
		declarations := make([]string, 0, len(set.components))
		for class := range set.components {
			declarations = append(declarations, class)
		}
		for _, declared := range declarations {
			_, public := set.exported[strings.ReplaceAll(declared, "/", ".")]
			seen := map[string]bool{}
			for class := declared; class != "" && !seen[class] && len(seen) < 64; class = parents[scope][class] {
				seen[class] = true
				set.components[class] = struct{}{}
				if public {
					set.exported[strings.ReplaceAll(class, "/", ".")] = struct{}{}
				}
			}
		}
	}
}
