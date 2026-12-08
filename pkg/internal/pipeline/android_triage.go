package pipeline

import (
	"encoding/xml"
	"io"
	"mega-analyzer/pkg/logger"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/types"
)

// All manifest entry points receive scheduling priority, independently of
// exported state. Reachability is a scheduling hint, never a taint-source proof.
func manifestClassPriorities(result *types.AnalysisResult) map[string]int {
	ranks := make(map[string]int)
	if result == nil {
		return ranks
	}
	add := func(name string) {
		if strings.HasPrefix(name, ".") {
			name = result.AppPackage + name
		} else if !strings.ContainsAny(name, "./") {
			name = result.AppPackage + "." + name
		}
		if name != "" && name != result.AppPackage+"." {
			ranks["L"+serviceClassDescriptor(name)+";"] = 0
		}
	}
	if manifest := retainedAPKManifest(result); manifest != nil {
		add(manifest.Application.Name)
		for _, group := range [][]axml.Component{manifest.Activities, manifest.Services, manifest.Receivers, manifest.Providers} {
			for _, component := range group {
				add(component.Name)
			}
		}
	}
	for _, file := range result.Files {
		if file == nil || file.XMLData == nil {
			continue
		}
		for _, group := range [][]string{file.XMLData.Activities, file.XMLData.Services, file.XMLData.Receivers, file.XMLData.Providers} {
			for _, name := range group {
				add(name)
			}
		}
		if file.XMLData.ManifestSource != "" {
			decoder := xml.NewDecoder(strings.NewReader(file.XMLData.ManifestSource))
			for {
				token, err := decoder.Token()
				if err != nil {
					break
				}
				if element, ok := token.(xml.StartElement); ok && element.Name.Local == "application" {
					for _, attr := range element.Attr {
						if attr.Name.Local == "name" && attr.Name.Space == androidServiceNamespace {
							add(attr.Value)
						}
					}
				}
			}
		}
	}
	for hop := 0; hop < 2; hop++ {
		next := make(map[string]int)
		for _, file := range result.Files {
			if file == nil || file.SmaliClass == nil {
				continue
			}
			class := file.SmaliClass
			rank, ok := ranks["L"+serviceClassDescriptor(class.Name)+";"]
			if !ok || rank != hop {
				continue
			}
			refs := append([]string{class.SuperClass}, class.Interfaces...)
			for _, field := range class.Fields {
				if strings.HasPrefix(field.Type, "L") {
					refs = append(refs, field.Type)
				}
			}
			for _, ref := range refs {
				name := "L" + serviceClassDescriptor(ref) + ";"
				if _, exists := ranks[name]; !exists {
					next[name] = hop + 1
				}
			}
			for _, method := range class.Methods {
				for _, call := range method.Invokes {
					name := "L" + serviceClassDescriptor(call.Class) + ";"
					if _, exists := ranks[name]; !exists {
						next[name] = hop + 1
					}
				}
			}
		}
		for name, rank := range next {
			ranks[name] = rank
		}
	}
	return ranks
}

func hasSocketAPI(class *types.SmaliClass) bool {
	if class == nil {
		return false
	}
	for _, method := range class.Methods {
		for _, call := range method.Invokes {
			name := serviceClassDescriptor(call.Class)
			if name == "java/net/Socket" || name == "java/net/InetSocketAddress" || name == "java/nio/channels/AsynchronousSocketChannel" || name == "java/nio/channels/SocketChannel" {
				return true
			}
		}
	}
	return false
}

// enrichAndroidTriage correlates capabilities without assuming execution,
// permission grants, C2 ownership, or a ransom demand.
func (p *Pipeline) enrichAndroidTriage() {
	if p.result == nil {
		return
	}
	p.detectOfflineActivityReentry()
	priorities := manifestClassPriorities(p.result)
	permissions := make(map[string]bool)
	for _, file := range p.result.Files {
		if file != nil && file.XMLData != nil {
			for _, perm := range file.XMLData.Permissions {
				permissions[perm] = true
			}
		}
	}
	bootPersistence, singleInstance := false, make(map[string]bool)
	if manifest := retainedAPKManifest(p.result); manifest != nil {
		for _, activity := range manifest.Activities {
			if activity.LaunchMode == "singleInstance" || activity.LaunchMode == "3" {
				singleInstance[serviceClassDescriptor(activity.Name)] = true
			}
		}
		for _, receiver := range manifest.Receivers {
			if receiver.Enabled != nil && !*receiver.Enabled {
				continue
			}
			for _, filter := range receiver.IntentFilts {
				if filter.Priority <= 0 {
					continue
				}
				for _, action := range filter.Actions {
					if action == "android.intent.action.BOOT_COMPLETED" || action == "android.intent.action.LOCKED_BOOT_COMPLETED" {
						bootPersistence = true
					}
				}
			}
		}
	}
	manifestPersistence := (permissions["android.permission.RECEIVE_BOOT_COMPLETED"] && bootPersistence) || (permissions["android.permission.FOREGROUND_SERVICE"] && permissions["android.permission.WAKE_LOCK"])
	networkPackages := make(map[string]bool)
	for _, file := range p.result.Files {
		if file != nil && file.SmaliClass != nil && hasSocketAPI(file.SmaliClass) {
			networkPackages[file.SmaliClass.PackageName] = true
		}
	}
	for _, file := range p.result.Files {
		if file == nil {
			continue
		}
		if file.SmaliClass == nil {
			if file.Type == types.FileTypeXML {
				p.enrichAndroidResource(file)
			}
			continue
		}
		class := file.SmaliClass
		if networkPackages[class.PackageName] {
			for i := range file.Matches {
				match := &file.Matches[i]
				if match.Category == types.CategoryHardcodedIP && strings.Contains(match.Context, "no obvious network context") {
					match.Context = strings.ReplaceAll(match.Context, "no obvious network context", "socket APIs in same package; usage unresolved")
					if match.Metadata == nil {
						match.Metadata = make(map[string]string)
					}
					match.Metadata["network_context"] = "package_socket_api"
				}
			}
		}
		if file.IsLibrary || !permissions["android.permission.SYSTEM_ALERT_WINDOW"] {
			continue
		}
		overlay, persist, blocking := false, manifestPersistence, singleInstance[serviceClassDescriptor(class.Name)]
		for _, method := range class.Methods {
			blocking = blocking || method.Name == "onKeyDown" || method.Name == "onKeyUp"
			for _, call := range method.Invokes {
				owner := serviceClassDescriptor(call.Class)
				overlay = overlay || (owner == "android/view/WindowManager" && call.Method == "addView") || call.Method == "setFullScreenIntent"
				persist = persist || (owner == "android/app/AlarmManager" && (call.Method == "setExactAndAllowWhileIdle" || call.Method == "setExact")) || call.Method == "startForeground"
				blocking = blocking || (owner == "android/view/KeyEvent" && call.Method == "getKeyCode")
			}
			for _, literal := range method.StringConsts {
				overlay = overlay || strings.Contains(literal.Value, "MANAGE_OVERLAY_PERMISSION")
			}
		}
		// Boot declarations alone do not prove persistence in an unrelated UI class.
		_, reachable := priorities["L"+serviceClassDescriptor(class.Name)+";"]
		if !overlay || !persist || !reachable {
			continue
		}
		description := "Persistent overlay capability (offline locker candidate)"
		if blocking {
			description = "Persistent overlay with blocking UI controls (offline locker candidate)"
		}
		match := newMatch(types.CategoryMalware, file.Path, 0, description, "offline_persistent_overlay", blocking)
		match.Severity = types.SeverityInfo
		if blocking {
			match.Severity = types.SeverityHigh
		} else {
			match.Category = types.CategorySecurity
		}
		match.FalsePositiveHints = "Kiosk and accessibility tools may intentionally combine these capabilities. No ransom demand or actual device lock is proven."
		match.RequiredNextEvidence = "Inspect overlay layout, key handling, permission grants and the persistence callback."
		file.Matches = append(file.Matches, match)
	}
}

func (p *Pipeline) enrichAndroidResource(file *types.FileAnalysis) {
	for _, match := range file.Matches {
		if match.Pattern == "android_resource_capabilities" {
			return
		}
	}
	normalized := strings.ReplaceAll(filepath.ToSlash(file.Path), "\\", "/")
	if !strings.Contains(normalized, "res/xml/") {
		return
	}
	path := file.Path
	if !filepath.IsAbs(path) {
		path = filepath.Join(p.result.TargetDir, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if err != nil || len(data) > 2<<20 {
		return
	}
	if axml.IsBinaryXML(data) {
		decoded, err := axml.Decode(data)
		if err != nil {
			return
		}
		data = decoded.XMLBytes
	}
	detectAndroidResourceCapabilities(data, file)
}

func detectAndroidResourceCapabilities(data []byte, file *types.FileAnalysis) {
	decoder := xml.NewDecoder(strings.NewReader(string(data)))
	var root string
	var facts []string
	inPolicies := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return
		}
		switch element := token.(type) {
		case xml.StartElement:
			if root == "" {
				root = element.Name.Local
			}
			if root == "device-admin" {
				if element.Name.Local == "uses-policies" {
					inPolicies = true
				} else if inPolicies {
					switch element.Name.Local {
					case "wipe-data", "reset-password", "force-lock", "disable-camera":
						facts = append(facts, element.Name.Local)
					}
				}
			}
			if root == "accessibility-service" {
				for _, attr := range element.Attr {
					if attr.Name.Space != androidServiceNamespace || attr.Value != "true" {
						continue
					}
					switch attr.Name.Local {
					case "canPerformGestures", "canRetrieveWindowContent", "canRequestFilterKeyEvents":
						facts = append(facts, attr.Name.Local+"=true")
					}
				}
			}
		case xml.EndElement:
			if element.Name.Local == "uses-policies" {
				inPolicies = false
			}
		}
	}
	if len(facts) == 0 {
		return
	}
	sort.Strings(facts)
	match := newMatch(types.CategorySecurity, file.Path, 0, "Declared "+root+" capabilities: "+strings.Join(facts, ", "), "android_resource_capabilities", false)
	match.Severity = types.SeverityInfo
	match.EvidenceType = "manifest_declaration"
	file.Matches = append(file.Matches, match)
}

// Keep a bounded-to-input class index until scheduling. Quiet obfuscated
// component implementations must not vanish merely because no string matched.
func (p *Pipeline) prepareAndroidTriage() {
	if p.result == nil || len(p.androidCodeIndex) == 0 {
		return
	}
	view := types.AnalysisResult{
		TargetDir:  p.result.TargetDir,
		AppPackage: p.result.AppPackage,
		Files:      make(map[string]*types.FileAnalysis, len(p.result.Files)+len(p.androidCodeIndex)),
	}
	for path, file := range p.result.Files {
		view.Files[path] = file
	}
	for path, file := range p.androidCodeIndex {
		view.Files[path] = file
	}
	ranks := manifestClassPriorities(&view)
	// Classifiers run over all parsed classes before data-flow/GNN scheduling.
	classifier := &Pipeline{result: &view, filter: p.filter}
	classifier.markObfuscatedLibraryPackages()
	classifier.markReferencedSDKPackages()
	kept, excluded := 0, 0
	for path, file := range p.androidCodeIndex {
		if file.IsLibrary {
			excluded++
			continue
		}
		rank, reachable := ranks["L"+serviceClassDescriptor(file.SmaliClass.Name)+";"]
		if reachable && rank <= 2 {
			if _, exists := p.result.Files[path]; !exists {
				p.result.Files[path] = file
				kept++
			}
		}
	}
	logger.Info("Android code context prepared", "retained_component_classes", kept, "sdk_classes", excluded)
}

// Resource declarations are inventory, not a claim that policies were granted.
type AndroidResourceCapabilitiesDetector struct{}

func (*AndroidResourceCapabilitiesDetector) Name() string { return "android_resource_capabilities" }
func (*AndroidResourceCapabilitiesDetector) SupportsFile(kind types.FileType, path string) bool {
	return kind == types.FileTypeXML && strings.Contains(strings.ReplaceAll(path, "\\", "/"), "res/xml/")
}
func (d *AndroidResourceCapabilitiesDetector) Detect(ctx *FileDetectContext, file *types.FileAnalysis) {
	if ctx == nil || file == nil || !d.SupportsFile(ctx.FileType, ctx.Path) {
		return
	}
	for _, match := range file.Matches {
		if match.Pattern == "android_resource_capabilities" {
			return
		}
	}
	data := ctx.Content
	if axml.IsBinaryXML(data) {
		decoded, err := axml.Decode(data)
		if err != nil {
			return
		}
		data = decoded.XMLBytes
	}
	detectAndroidResourceCapabilities(data, file)
}
