package pipeline

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const androidServiceNamespace = "http://schemas.android.com/apk/res/android"

type androidServiceDeclaration struct {
	class, permission, enabled, snippet string
	line                                int
	file                                string
}

type androidServiceContext struct {
	file            string
	known           bool
	services        []androidServiceDeclaration
	classes         map[string]*types.SmaliClass
	byFile          map[string]string
	manifestForFile map[string]string
	knownManifests  map[string]bool
}

func newAndroidServiceContext(result *types.AnalysisResult) *androidServiceContext {
	c := &androidServiceContext{classes: make(map[string]*types.SmaliClass), byFile: make(map[string]string), manifestForFile: map[string]string{}, knownManifests: map[string]bool{}}
	owners := recoveredManifestOwners(result)
	for key, file := range result.Files {
		if file == nil || file.SmaliClass == nil {
			continue
		}
		name := serviceClassDescriptor(file.SmaliClass.Name)
		c.classes[name] = file.SmaliClass
		c.byFile[filepath.Clean(key)] = name
		c.byFile[filepath.Clean(file.Path)] = name
		if owner := owners[file.Hash]; owner != "" {
			c.manifestForFile[filepath.Clean(key)] = canonicalArtifactPath(result.TargetDir, owner)
			c.manifestForFile[filepath.Clean(file.Path)] = canonicalArtifactPath(result.TargetDir, owner)
		}
	}
	manifestPath := filepath.Join(result.TargetDir, "AndroidManifest.xml")
	c.file = canonicalArtifactPath(result.TargetDir, manifestPath)
	if data, err := os.ReadFile(manifestPath); err == nil {
		c.services, c.known = parseAndroidServiceDeclarations(data)
		c.knownManifests[c.file] = c.known
		for i := range c.services {
			c.services[i].file = c.file
		}
	}
	// Recovered containers declare their components in their own manifest:
	// the stage-2 installer manifest (recovered as
	// "assets/<blob> (staged-stream-recovered)!/AndroidManifest.xml") declares
	// the stage-3 service classes, and checking against the outer manifest
	// alone reported those classes as undeclared. The in-memory manifest text
	// of every scanned manifest joins the declaration pool.
	for path, fa := range result.Files {
		if fa == nil || fa.XMLData == nil || fa.XMLData.ManifestSource == "" {
			continue
		}
		services, ok := parseAndroidServiceDeclarations([]byte(fa.XMLData.ManifestSource))
		declFile := canonicalArtifactPath(result.TargetDir, path)
		c.knownManifests[declFile] = ok
		if !ok {
			continue
		}
		for i := range services {
			services[i].file = declFile
			c.services = append(c.services, services[i])
		}
		if len(services) > 0 {
			c.known = true
		}
	}
	// Dropped APK manifests run to hundreds of kilobytes and exceed the
	// per-file manifest context limit, so the embedded scanner hands their
	// decoded XML over directly.
	for _, data := range result.RecoveredManifests {
		services, ok := parseAndroidServiceDeclarations(data)
		if !ok {
			continue
		}
		c.services = append(c.services, services...)
		if len(services) > 0 {
			c.known = true
		}
	}
	return c
}

func recoveredManifestOwners(result *types.AnalysisResult) map[string]string {
	owners := map[string]string{}
	if result == nil || result.CodeRecovery == nil {
		return owners
	}
	artifacts := make(map[string]types.RecoveredArtifact, len(result.CodeRecovery.Artifacts))
	for _, a := range result.CodeRecovery.Artifacts {
		if a.SHA256 != "" && (a.Kind == "apk" || a.Kind == "dex") {
			artifacts[a.SHA256] = a
		}
	}
	// Recovery preserves an APK's original source in artifact metadata while
	// scanning its saved content-addressed copy. Resolve both names to the
	// manifest actually retained in this result, so its sibling DEX files use
	// the same scope for graph, SDK and service-declaration checks.
	manifests := make(map[string]string)
	for file, analysis := range result.Files {
		if analysis != nil && analysis.XMLData != nil && isAndroidManifestPath(file) {
			manifests[canonicalArtifactPath(result.TargetDir, file)] = strings.ReplaceAll(file, "\\", "/")
		}
	}
	// Loose DEX recovered from an outer asset still implements the outer
	// manifest. In particular, every DEX in a decrypted multi-DEX container
	// shares that APK's namespace; treating each SHA as an independent APK
	// loses manifest entries and calls between its sibling DEX files. An APK
	// container creates its own boundary and DEX descendants inherit it.
	// Missing/cyclic provenance stays unknown instead of borrowing an outer
	// component with a coincidentally equal class name.
	resolved, resolving := map[string]string{}, map[string]bool{}
	var ownerFor func(string, int) string
	ownerFor = func(hash string, depth int) string {
		if owner, ok := resolved[hash]; ok {
			return owner
		}
		artifact, ok := artifacts[hash]
		if !ok || depth >= 64 || resolving[hash] {
			return ""
		}
		resolving[hash] = true
		source := strings.ReplaceAll(artifact.Metadata["source_path"], "\\", "/")
		owner := ""
		if artifact.Kind == "apk" {
			if source != "" {
				owner = source + "!/AndroidManifest.xml"
			}
			for _, candidate := range []string{owner, "recovered_code/" + hash + ".apk!/AndroidManifest.xml"} {
				if retained := manifests[canonicalArtifactPath(result.TargetDir, candidate)]; retained != "" {
					owner = retained
					break
				}
			}
		} else if parent := artifact.Metadata["parent_sha256"]; parent != "" {
			owner = ownerFor(parent, depth+1)
		} else if source != "" && !strings.Contains(source, "!/") && !strings.Contains(source, "#code/") && !strings.HasPrefix(source, "recovered_code/") {
			owner = "AndroidManifest.xml"
		}
		delete(resolving, hash)
		resolved[hash] = owner
		return owner
	}
	for _, a := range result.CodeRecovery.Artifacts {
		if a.Kind == "dex" {
			if manifest := ownerFor(a.SHA256, 0); manifest != "" {
				owners[a.SHA256] = manifest
			}
		}
	}
	return owners
}

func serviceClassDescriptor(name string) string {
	name = strings.TrimSpace(name)
	if strings.HasPrefix(name, "L") && strings.HasSuffix(name, ";") {
		name = name[1 : len(name)-1]
	}
	return strings.ReplaceAll(name, ".", "/")
}

// Absence is meaningful only for a complete, namespace-aware manifest with a
// single application. Invalid or resource-valued enabled states stay unknown.
func parseAndroidServiceDeclarations(data []byte) ([]androidServiceDeclaration, bool) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	depth, applications := 0, 0
	rootSeen, inApplication := false, false
	packageName := ""
	var services []androidServiceDeclaration
	seen := make(map[string]bool)
	for {
		offset := decoder.InputOffset()
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		switch element := token.(type) {
		case xml.StartElement:
			depth++
			if depth == 1 {
				if rootSeen || element.Name.Space != "" || element.Name.Local != "manifest" {
					return nil, false
				}
				rootSeen = true
				for _, attr := range element.Attr {
					if attr.Name.Space == "" && attr.Name.Local == "package" {
						if packageName != "" {
							return nil, false
						}
						packageName = strings.TrimSpace(attr.Value)
					}
				}
			}
			if depth == 2 && element.Name.Space == "" && element.Name.Local == "application" {
				applications++
				inApplication = true
			}
			if element.Name.Space != "" || element.Name.Local != "service" {
				continue
			}
			if depth != 3 || !inApplication {
				return nil, false
			}
			name, permission, enabled := "", "", "true"
			attrs := make(map[string]bool)
			for _, attr := range element.Attr {
				if attr.Name.Space != androidServiceNamespace {
					continue
				}
				if attrs[attr.Name.Local] {
					return nil, false
				}
				attrs[attr.Name.Local] = true
				switch attr.Name.Local {
				case "name":
					name = strings.TrimSpace(attr.Value)
				case "permission":
					permission = attr.Value
				case "enabled":
					enabled = attr.Value
				}
			}
			if name == "" || strings.HasPrefix(name, "@") || strings.HasPrefix(name, "?") {
				return nil, false
			}
			if strings.HasPrefix(name, ".") {
				name = packageName + name
			} else if !strings.Contains(name, ".") {
				name = packageName + "." + name
			}
			name = serviceClassDescriptor(name)
			if seen[name] {
				return nil, false
			}
			seen[name] = true
			tail := bytes.TrimLeft(data[offset:], " \t\r\n")
			if end := bytes.IndexByte(tail, '>'); end >= 0 {
				tail = tail[:end+1]
			}
			services = append(services, androidServiceDeclaration{class: name, permission: permission,
				enabled: enabled, snippet: string(tail), line: bytes.Count(data[:offset], []byte{'\n'}) + 1})
		case xml.EndElement:
			if depth == 2 && element.Name.Space == "" && element.Name.Local == "application" {
				inApplication = false
			}
			depth--
		}
	}
	return services, rootSeen && packageName != "" && applications == 1 && depth == 0
}

func (c *androidServiceContext) serviceFamily(class string) (family, permission string) {
	seen := make(map[string]bool)
	for class != "" && !seen[class] {
		seen[class] = true
		switch class {
		case "android/service/notification/NotificationListenerService":
			return "notification listener", "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
		case "android/accessibilityservice/AccessibilityService":
			return "accessibility service", "android.permission.BIND_ACCESSIBILITY_SERVICE"
		case "android/app/Service", "android/app/IntentService", "androidx/core/app/JobIntentService":
			return "service", ""
		}
		parent := c.classes[class]
		if parent == nil {
			break
		}
		class = serviceClassDescriptor(parent.SuperClass)
	}
	return "", ""
}

func (c *androidServiceContext) isSubclass(child, ancestor string) bool {
	seen := make(map[string]bool)
	for child != "" && !seen[child] {
		if child == ancestor {
			return true
		}
		seen[child] = true
		parent := c.classes[child]
		if parent == nil {
			break
		}
		child = serviceClassDescriptor(parent.SuperClass)
	}
	return false
}

// Enrich API observations only. Independent vulnerability/data-flow findings
// keep their assessment; missing lifecycle declarations do not prove dead code.
func (c *androidServiceContext) annotate(item *finding.Finding, class string) {
	if item.Kind != finding.KindInventory {
		return
	}
	class = serviceClassDescriptor(class)
	family, binding := c.serviceFamily(class)
	if family == "" {
		return
	}
	limitation := "A complete canonical Android service declaration could not be verified; lifecycle activation and runtime grants remain unknown."
	condition := "Android service declaration: unknown"
	var declaration *androidServiceDeclaration
	scope := ""
	for _, location := range item.Locations {
		if owner := c.manifestForFile[filepath.Clean(location.File)]; owner != "" {
			scope = owner
			break
		}
	}
	known := c.known
	if scope != "" {
		known = c.knownManifests[scope]
	}
	if known {
		condition = "Android service declaration: no matching declared class or analyzed subclass"
		limitation = fmt.Sprintf("No manifest %s declaration matches this class or an analyzed subclass. Android lifecycle callback reachability is not established; code may still have other callers.", family)
		for i := range c.services {
			candidate := &c.services[i]
			if scope != "" && candidate.file != scope {
				continue
			}
			if !c.isSubclass(candidate.class, class) {
				continue
			}
			if binding != "" && candidate.permission != binding {
				condition = "Android service declaration: required binding permission not verified"
				limitation = "A matching service lacks the required " + binding + " declaration; platform callback binding is not established."
				continue
			}
			declaration = candidate
			if candidate.file != "" && candidate.file != c.file {
				condition = "Android service declaration in recovered container manifest: " + strings.ReplaceAll(candidate.class, "/", ".") + "; enabled=" + candidate.enabled
			} else {
				condition = "Android service declaration: " + strings.ReplaceAll(candidate.class, "/", ".") + "; enabled=" + candidate.enabled
			}
			limitation = "A service declaration does not establish lifecycle activation, required user grants or the calling path."
			if candidate.enabled == "false" {
				limitation = "The matching service is declared with enabled=false. Code can enable it later; verify activation and the required runtime grants."
			} else if candidate.enabled != "true" {
				limitation = "The matching service's enabled value is unresolved; declaration, runtime activation and user grants are separate facts."
			}
			break
		}
	}
	if item.Explanation == nil {
		item.Explanation = &finding.Explanation{Status: "observation", Summary: item.Description}
	}
	// Match explanations may be shared with the retained raw result.
	explanation := *item.Explanation
	explanation.Conditions = appendServiceContextOnce(explanation.Conditions, condition)
	explanation.Limitations = appendServiceContextOnce(explanation.Limitations, limitation)
	explanation.NextChecks = appendServiceContextOnce(explanation.NextChecks, "Verify the manifest declaration, component activation, actual Android grants and reachable callers of the API.")
	item.Explanation = &explanation
	if declaration != nil {
		declFile := declaration.file
		if declFile == "" {
			declFile = c.file
		}
		item.Evidence = append(item.Evidence, finding.NewEvidence("manifest_service_declaration",
			"Declared Android "+family, declaration.snippet, finding.Location{File: declFile, Line: declaration.line}))
	}
}

func appendServiceContextOnce(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(append([]string(nil), values...), value)
}
