package pipeline

import (
	"fmt"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

type ratCapabilityClass struct {
	path, scope, name string
	class             *types.SmaliClass
}

type ratAccessibilityCapability struct {
	unit     ratCapabilityClass
	evidence []bankingWitness
}

type ratProjectionLink struct {
	service, projection bankingWitness
	projected           []bankingWitness
}

// Keep the correlation inside a declared service and its verified owning
// manifest. Recovered sibling DEX can supply one application, but an embedded
// APK, unknown-parent DEX, or bundled SDK cannot donate a missing capability.
func androidRATCapabilityFindings(result *types.AnalysisResult) []finding.Finding {
	if result == nil {
		return nil
	}
	owners := recoveredManifestOwners(result)
	context := newAndroidServiceContext(result)
	var units []ratCapabilityClass
	classes := map[string]*types.SmaliClass{}
	definedMethods := map[string]map[string]bool{}
	key := func(scope, class string) string { return scope + "\x00" + class }
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || !file.IsAppCode || file.IsLibrary || file.SmaliClass == nil || file.SmaliClass.IsLibrary {
			continue
		}
		scope := manifestReachabilityScope(canonicalArtifactPath(result.TargetDir, path), file, owners)
		name := serviceClassDescriptor(file.SmaliClass.Name)
		units = append(units, ratCapabilityClass{path, scope, name, file.SmaliClass})
		classes[key(scope, name)] = file.SmaliClass
		methods := make(map[string]bool, len(file.SmaliClass.Methods))
		for _, method := range file.SmaliClass.Methods {
			methods[controlMethodKey(method)] = true
		}
		definedMethods[key(scope, name)] = methods
	}
	// Index every declaration once, rather than rescanning all manifest
	// services for each candidate AccessibilityService in attacker input.
	declarations := map[string]androidServiceDeclaration{}
	for _, service := range context.services {
		if service.permission != "android.permission.BIND_ACCESSIBILITY_SERVICE" || service.enabled != "true" {
			continue
		}
		manifest := canonicalArtifactPath(result.TargetDir, service.file)
		scope := strings.TrimSuffix(manifest, "!/AndroidManifest.xml")
		if manifest == "AndroidManifest.xml" || manifest == context.file {
			scope = "outer"
		}
		identity := key(scope, service.class)
		if _, exists := declarations[identity]; !exists {
			service.file = manifest
			declarations[identity] = service
		}
	}
	var controls []ratAccessibilityCapability
	controlClasses := map[string]bool{}
	var out []finding.Finding
	for _, unit := range units {
		if !ratAccessibilitySubclass(unit.scope, unit.name, classes) {
			continue
		}
		service, declared := declarations[key(unit.scope, unit.name)]
		if !declared {
			continue
		}
		declaration := bankingWitness{finding.Location{File: service.file, Class: unit.class.Name, Line: service.line}, service.snippet}
		features := map[string]bankingWitness{}
		var overlay []bankingWitness
		for _, method := range unit.class.Methods {
			for _, call := range method.Invokes {
				owner := serviceClassDescriptor(call.Class)
				if owner != "android/accessibilityservice/AccessibilityService" && !ratAccessibilitySubclass(unit.scope, owner, classes) {
					continue
				}
				if ratAccessibilityControlCall(call) {
					if _, exists := features[call.Method]; !exists {
						features[call.Method] = bankingWitness{finding.Location{File: unit.path, Class: unit.class.Name, Method: method.Name, Line: call.Line}, call.FullSignature()}
					}
				}
			}
			if overlay == nil {
				overlay = ratResolvedOverlayEvidence(unit.path, unit.class.Name, method)
			}
		}
		if len(features) != 3 || len(overlay) == 0 {
			continue
		}
		evidence := []bankingWitness{declaration, features["dispatchGesture"], features["getRootInActiveWindow"], features["performGlobalAction"]}
		evidence = append(evidence, overlay...)
		controls = append(controls, ratAccessibilityCapability{unit, evidence})
		controlClasses[key(unit.scope, unit.name)] = true
		item := controlFinding("android.rat.accessibility_control_overlay", "Accessibility screen control combined with a verified overlay window",
			"A declared, enabled AccessibilityService defines gesture injection, active-window node access and global UI actions, and passes a resolved Android overlay-window type to ViewManager.addView. This conjunction exposes a high-priority screen-reading and device-control capability. Authorized accessibility and remote-support tools can also implement it; operator command delivery, user authorization, granted access and runtime use are not established by these static call sites.", "high", finding.KindMalware, evidence...)
		out = append(out, item)
	}
	if len(controls) == 0 {
		return out
	}
	// Projected frames must be backed by an ImageReader surface in the same
	// method as createVirtualDisplay. Nested class families can implement the
	// helper, but unrelated projection classes are never joined by package name.
	projection := map[string][]bankingWitness{}
	for _, unit := range units {
		for _, method := range unit.class.Methods {
			if evidence := ratProjectionSurfaceEvidence(unit.path, unit.class.Name, method); len(evidence) > 0 {
				family := strings.SplitN(unit.name, "$", 2)[0]
				if projection[key(unit.scope, family)] == nil {
					projection[key(unit.scope, family)] = evidence
				}
			}
		}
	}
	if len(projection) == 0 {
		return finding.Dedupe(out)
	}
	links := ratCommonProjectionCallers(units, controlClasses, projection, definedMethods)
	for _, control := range controls {
		link, linked := links[key(control.unit.scope, control.unit.name)]
		if !linked {
			continue
		}
		evidence := append([]bankingWitness{}, control.evidence...)
		evidence = append(evidence, link.service, link.projection)
		evidence = append(evidence, link.projected...)
		out = append(out, controlFinding("android.rat.accessibility_media_projection", "Controller links accessibility screen control and MediaProjection capture",
			"One app method calls both the declared screen-control AccessibilityService and an app-defined MediaProjection helper family. That helper family creates a VirtualDisplay in a method that obtains an ImageReader surface. Combined with the service's gesture, node-reading, global-action and overlay capabilities, this provides a high-priority screen-capture/control correlation. The class-family association is static; a particular received command, image-to-network data flow, user consent and successful capture are not proven.", "high", finding.KindMalware, evidence...))
	}
	return finding.Dedupe(out)
}

// Visit each app invocation once. Each method retains its final service call
// per candidate and final projection call, preserving the original witness
// selection. The first matching method in stable file/method order wins for
// each service, without a control-count multiplier over the whole program.
func ratCommonProjectionCallers(units []ratCapabilityClass, controls map[string]bool, projections map[string][]bankingWitness, definedMethods map[string]map[string]bool) map[string]ratProjectionLink {
	links := map[string]ratProjectionLink{}
	for _, unit := range units {
		for _, method := range unit.class.Methods {
			serviceCalls := map[string]bankingWitness{}
			var serviceOrder []string
			var projectionCall *bankingWitness
			var projected []bankingWitness
			for _, call := range method.Invokes {
				owner := serviceClassDescriptor(call.Class)
				identity := unit.scope + "\x00" + owner
				if !definedMethods[identity][controlInvokeKey(call)] {
					continue
				}
				w := bankingWitness{finding.Location{File: unit.path, Class: unit.class.Name, Method: method.Name, Line: call.Line}, call.FullSignature()}
				if controls[identity] {
					if _, exists := serviceCalls[identity]; !exists {
						serviceOrder = append(serviceOrder, identity)
					}
					serviceCalls[identity] = w
				}
				if ev := projections[unit.scope+"\x00"+strings.SplitN(owner, "$", 2)[0]]; len(ev) > 0 {
					copy := w
					projectionCall, projected = &copy, ev
				}
			}
			if projectionCall == nil {
				continue
			}
			for _, identity := range serviceOrder {
				if _, exists := links[identity]; !exists {
					links[identity] = ratProjectionLink{serviceCalls[identity], *projectionCall, projected}
				}
			}
		}
	}
	return links
}

func ratAccessibilityControlCall(call types.Invoke) bool {
	switch call.Method {
	case "dispatchGesture":
		return call.Params == "Landroid/accessibilityservice/GestureDescription;Landroid/accessibilityservice/AccessibilityService$GestureResultCallback;Landroid/os/Handler;" && call.ReturnType == "Z"
	case "getRootInActiveWindow":
		return call.Params == "" && call.ReturnType == "Landroid/view/accessibility/AccessibilityNodeInfo;"
	case "performGlobalAction":
		return call.Params == "I" && call.ReturnType == "Z"
	}
	return false
}

func ratProjectionSurfaceEvidence(path, class string, method types.SmaliMethod) []bankingWitness {
	surfaces := map[string]bankingWitness{}
	var pending *bankingWitness
	for offset, raw := range method.Body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if controlBlockBoundary(line) {
			clear(surfaces)
			pending = nil
			continue
		}
		if strings.HasPrefix(line, ".") || line == "" {
			continue
		}
		loc := finding.Location{File: path, Class: class, Method: method.Name, Line: method.LineStart + offset}
		if strings.HasPrefix(line, "invoke-") {
			pending = nil
			call, ok := parseCryptoInvoke(line)
			if !ok {
				clear(surfaces)
				continue
			}
			owner := serviceClassDescriptor(call.classDesc)
			if owner == "android/media/ImageReader" && call.method == "getSurface" && strings.HasSuffix(call.raw, "->getSurface()Landroid/view/Surface;") {
				w := bankingWitness{loc, call.raw}
				pending = &w
			}
			if owner == "android/media/projection/MediaProjection" && call.method == "createVirtualDisplay" &&
				strings.HasSuffix(call.raw, "->createVirtualDisplay(Ljava/lang/String;IIIILandroid/view/Surface;Landroid/hardware/display/VirtualDisplay$Callback;Landroid/os/Handler;)Landroid/hardware/display/VirtualDisplay;") && len(call.registers) == 9 {
				if surface, found := surfaces[call.registers[6]]; found {
					return []bankingWitness{surface, {loc, call.raw + "; surface argument resolves to ImageReader.getSurface"}}
				}
			}
			continue
		}
		if ratNonWritingInstruction(line) {
			pending = nil
			continue
		}
		dest := parseDestRegister(line)
		if dest != "" {
			var source *bankingWitness
			if strings.HasPrefix(line, "move-result-object ") {
				source = pending
			} else if strings.HasPrefix(line, "move-object") {
				parts := strings.Fields(strings.ReplaceAll(line, ",", " "))
				if len(parts) == 3 {
					if w, found := surfaces[parts[2]]; found {
						copy := w
						source = &copy
					}
				}
			}
			delete(surfaces, dest)
			if source != nil {
				surfaces[dest] = *source
			}
		}
		pending = nil
	}
	return nil
}

func ratAccessibilitySubclass(scope, name string, classes map[string]*types.SmaliClass) bool {
	seen := map[string]bool{}
	for depth := 0; name != "" && depth < 32 && !seen[name]; depth++ {
		if name == "android/accessibilityservice/AccessibilityService" {
			return true
		}
		seen[name] = true
		class := classes[scope+"\x00"+name]
		if class == nil {
			return false
		}
		name = serviceClassDescriptor(class.SuperClass)
	}
	return false
}

// Resolve the type argument and layout object identity within one basic block.
// Merely constructing LayoutParams or mentioning an overlay constant is not
// sufficient, and a different/unresolved layout passed to addView cannot borrow it.
func ratResolvedOverlayEvidence(path, class string, method types.SmaliMethod) []bankingWitness {
	type layoutState struct {
		kind int64
		w    bankingWitness
	}
	values := newControlLiterals()
	objects := map[string]int{}
	layouts := map[int]layoutState{}
	nextObject := 0
	for offset, raw := range method.Body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if controlBlockBoundary(line) {
			clear(objects)
			clear(layouts)
			values.step(line)
			continue
		}
		loc := finding.Location{File: path, Class: class, Method: method.Name, Line: method.LineStart + offset}
		if strings.HasPrefix(line, "invoke-") {
			call, ok := parseCryptoInvoke(line)
			if !ok {
				clear(objects)
				clear(layouts)
				continue
			}
			owner := serviceClassDescriptor(call.classDesc)
			if owner == "android/view/WindowManager$LayoutParams" && call.method == "<init>" && strings.HasSuffix(call.raw, "-><init>(IIIII)V") && len(call.registers) == 6 {
				identity := objects[call.registers[0]]
				kind, known := values.ints[call.registers[3]]
				if identity != 0 && known && (kind == 2002 || kind == 2003 || kind == 2006 || kind == 2007 || kind == 2010 || kind == 2032 || kind == 2038) {
					layouts[identity] = layoutState{kind, bankingWitness{loc, call.raw + fmt.Sprintf("; resolved overlay window type=%d", kind)}}
				}
			}
			if (owner == "android/view/ViewManager" || owner == "android/view/WindowManager") && call.method == "addView" && len(call.registers) == 3 {
				if layout, exists := layouts[objects[call.registers[2]]]; exists {
					return []bankingWitness{layout.w, {loc, call.raw + fmt.Sprintf("; same LayoutParams object, overlay window type=%d", layout.kind)}}
				}
			}
			if owner != "android/view/WindowManager$LayoutParams" || call.method != "<init>" {
				for _, register := range call.registers {
					delete(layouts, objects[register])
				}
			}
			continue
		}
		if strings.HasPrefix(line, "iput ") && strings.HasSuffix(line, "Landroid/view/WindowManager$LayoutParams;->type:I") {
			parts := strings.Fields(strings.ReplaceAll(line, ",", " "))
			if len(parts) >= 3 {
				delete(layouts, objects[parts[2]])
			}
		}
		if ratNonWritingInstruction(line) {
			continue
		}
		dest := parseDestRegister(line)
		if dest != "" {
			identity := 0
			if strings.HasPrefix(line, "move-object") && !strings.HasPrefix(line, "move-result") {
				parts := strings.Fields(strings.ReplaceAll(line, ",", " "))
				if len(parts) == 3 {
					identity = objects[parts[2]]
				}
			}
			delete(objects, dest)
			if strings.HasPrefix(line, "new-instance ") && strings.HasSuffix(line, "Landroid/view/WindowManager$LayoutParams;") {
				nextObject++
				identity = nextObject
			}
			if identity != 0 {
				objects[dest] = identity
			}
		}
		values.step(line)
	}
	return nil
}

func ratNonWritingInstruction(line string) bool {
	return strings.HasPrefix(line, "iput") || strings.HasPrefix(line, "sput") || strings.HasPrefix(line, "aput") || strings.HasPrefix(line, "monitor-") || strings.HasPrefix(line, "check-cast ")
}
