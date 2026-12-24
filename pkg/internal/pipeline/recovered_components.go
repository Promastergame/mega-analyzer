package pipeline

import (
	"path/filepath"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

type declaredComponent struct {
	kind    string
	actions []string
	line    int
}

func rootComponentIndex(root string) map[string][]declaredComponent {
	data, err := readEmbeddedCodeFile(filepath.Join(root, "AndroidManifest.xml"), 16<<20)
	if err != nil {
		return nil
	}
	manifest, err := bridgeDecodeManifest(data)
	if err != nil {
		return nil
	}
	supp := bridgeCollectSupplements(manifest.XMLBytes)
	offsets := types.NewLineOffsets(manifest.XMLBytes)
	lines := make(map[string]int, len(supp.components))
	for _, c := range supp.components {
		lines[c.kind+"\x00"+c.name] = offsets.LineAt(c.offset)
	}
	result := make(map[string][]declaredComponent)
	for _, group := range []struct {
		kind  string
		items []axml.Component
	}{
		{"activity", manifest.Activities}, {"service", manifest.Services}, {"receiver", manifest.Receivers}, {"provider", manifest.Providers},
	} {
		for _, c := range group.items {
			name := c.Name
			line, isDeclaration := lines[group.kind+"\x00"+name]
			// The decoder includes activity aliases in Activities. Only
			// concrete declarations require a matching implementation class.
			if !isDeclaration || name == "" || strings.ContainsAny(name, "/;") {
				continue
			}
			if strings.HasPrefix(name, ".") {
				name = manifest.Package + name
			} else if !strings.Contains(name, ".") {
				name = manifest.Package + "." + name
			}
			entry := declaredComponent{kind: group.kind, line: line}
			for _, filter := range c.IntentFilts {
				entry.actions = append(entry.actions, filter.Actions...)
			}
			result[name] = append(result[name], entry)
		}
	}
	return result
}

func unresolvedManifestComponents(classes map[string]struct{}, declared map[string][]declaredComponent) []types.UnresolvedManifestComponent {
	var unresolved []types.UnresolvedManifestComponent
	for class, components := range declared {
		if manifestClassDefined(classes, class) {
			continue
		}
		for _, component := range components {
			unresolved = append(unresolved, types.UnresolvedManifestComponent{Kind: component.kind, Class: class, Line: component.line})
		}
	}
	sort.Slice(unresolved, func(i, j int) bool {
		a, b := unresolved[i], unresolved[j]
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Class != b.Class {
			return a.Class < b.Class
		}
		return a.Kind < b.Kind
	})
	return unresolved
}

// Android manifests commonly spell a nested Java class with a dot even though
// its DEX descriptor uses '$'. Accept that spelling only when an actual class
// definition confirms the candidate; do not rewrite package segments or infer
// classes from names alone.
func manifestClassDefined(classes map[string]struct{}, name string) bool {
	if _, found := classes[name]; found {
		return true
	}
	for dot := strings.LastIndexByte(name, '.'); dot > 0; dot = strings.LastIndexByte(name[:dot], '.') {
		candidate := name[:dot] + "$" + name[dot+1:]
		if _, found := classes[candidate]; found {
			return true
		}
	}
	return false
}

func declaredComponentsForClass(declared map[string][]declaredComponent, name string) []declaredComponent {
	if components := declared[name]; len(components) > 0 {
		return components
	}
	for dollar := strings.LastIndexByte(name, '$'); dollar > 0; dollar = strings.LastIndexByte(name[:dollar], '$') {
		if components := declared[name[:dollar]+"."+name[dollar+1:]]; len(components) > 0 {
			return components
		}
	}
	return nil
}

// Join class definitions (including those with no other matches) to declarations
// in the outer manifest. A definition establishes presence, not runtime dispatch.
func (p *Pipeline) recordRecoveredComponents(index *embeddedCodeIndex, declared map[string][]declaredComponent) {
	for _, unit := range index.classes {
		name := devicePostClass(unit.class.Name)
		// Classes present in a recovered container are no longer phantom:
		// unresolved_manifest_components reconciles against this same set, so
		// registering them here keeps the phantom finding from contradicting
		// the recovered-manifest-component matches in the same report
		// (observed: "5 components missing from every analyzed DEX" while the
		// recovered-manifest-component rule found those exact classes).
		if p.analyzedClasses == nil {
			p.analyzedClasses = make(map[string]struct{})
		}
		p.analyzedClasses[name] = struct{}{}
		for _, component := range declaredComponentsForClass(declared, name) {
			loc := finding.Location{File: "AndroidManifest.xml", Line: component.line, Class: name}
			source := index.source + "#code/" + strings.ReplaceAll(name, ".", "/") + ".smali"
			desc := "The manifest declares a " + component.kind + " whose class is defined in the recovered DEX."
			m := newMatch(types.CategoryDynamicLoad, loc.File, loc.Line, desc, name, false)
			m.Severity, m.Score = types.SeverityInfo, 0
			m.Metadata = map[string]string{"rule_id": finding.RuleRecoveredComponent, "finding_kind": "inventory", "detector": "embedded_code", "title": "Manifest component in recovered DEX"}
			m.Evidence = []finding.Evidence{
				finding.NewEvidence("manifest_component", "Component declaration", component.kind+" "+name, loc),
				finding.NewEvidence("recovered_component_class", "Class definition in recovered DEX", name, finding.Location{File: source, Class: name}),
			}
			for _, action := range component.actions {
				m.Evidence = append(m.Evidence, finding.NewEvidence("component_action", "Intent action declared for this component", action, loc))
			}
			for _, method := range unit.class.Methods {
				if method.LineStart <= 0 || method.Access.IsStatic() || method.Access.IsAbstract() || method.Access.IsNative() {
					continue
				}
				sig := method.Name + "(" + method.Params + ")" + method.ReturnType
				if componentCallback(component.kind, sig) {
					m.Evidence = append(m.Evidence, finding.NewEvidence("component_callback", "Lifecycle method defined in recovered class", sig, finding.Location{File: source, Class: name, Method: method.Name, Line: method.LineStart}))
				}
			}
			m.Explanation = &finding.Explanation{Status: "observation", Summary: desc, Limitations: []string{"Runtime component instantiation and callback delivery have not been observed."}}
			p.result.RuleMatches = append(p.result.RuleMatches, m)
		}
	}
}

func componentCallback(kind, signature string) bool {
	switch kind {
	case "activity":
		return signature == "onCreate(Landroid/os/Bundle;)V"
	case "service":
		return signature == "onCreate()V" || signature == "onStartCommand(Landroid/content/Intent;II)I" || signature == "onBind(Landroid/content/Intent;)Landroid/os/IBinder;"
	case "receiver":
		return signature == "onReceive(Landroid/content/Context;Landroid/content/Intent;)V"
	case "provider":
		return signature == "onCreate()Z"
	}
	return false
}
