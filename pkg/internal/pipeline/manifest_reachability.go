package pipeline

import (
	"debug/elf"
	"encoding/xml"
	"fmt"
	"io"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
	"path/filepath"
	"slices"
	"strings"
)

func reachKey(file string, m *types.SmaliMethod) string {
	return file + "\x00" + m.Name + "(" + m.Params + ")" + m.ReturnType
}

type manifestReachabilityNode struct {
	file, class string // class is the owning APK/code-stage scope
	m           *types.SmaliMethod
	leaf        bool
}

// manifestMethodPath retains the report's bounded path while walking the full
// parent chain. Deep paths only need their entry and final 30 methods; formatting
// every intermediate method first creates allocations that are discarded.
func manifestMethodPath(key string, nodes map[string]manifestReachabilityNode, parent map[string]string) []string {
	var tail [32]string
	length := 0
	entry := ""
	for cur := key; cur != ""; cur = parent[cur] {
		if length < len(tail) {
			tail[length] = cur
		}
		length++
		entry = cur
	}
	label := func(key string) string {
		node := nodes[key]
		return node.file + "::" + node.m.Name + "(" + node.m.Params + ")" + node.m.ReturnType
	}
	if length <= len(tail) {
		path := make([]string, length)
		for i := range path {
			path[i] = label(tail[length-1-i])
		}
		return path
	}
	path := make([]string, len(tail))
	path[0], path[1] = label(entry), "…"
	for i := 2; i < len(path); i++ {
		path[i] = label(tail[len(path)-1-i])
	}
	return path
}

func manifestEntryClasses(data string) []string {
	d := xml.NewDecoder(strings.NewReader(data))
	pkg := ""
	out := []string{}
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil
		}
		e, ok := t.(xml.StartElement)
		if !ok {
			continue
		}
		if e.Name.Local == "manifest" {
			for _, a := range e.Attr {
				if a.Name.Local == "package" {
					pkg = a.Value
				}
			}
		}
		switch e.Name.Local {
		case "application", "activity", "service", "receiver", "provider", "activity-alias":
			for _, a := range e.Attr {
				if a.Name.Space != androidServiceNamespace || a.Name.Local != "name" && a.Name.Local != "targetActivity" {
					continue
				}
				name := a.Value
				if name == "" || strings.HasPrefix(name, "@") {
					continue
				}
				if strings.HasPrefix(name, ".") {
					name = pkg + name
				} else if !strings.Contains(name, ".") {
					name = pkg + "." + name
				}
				out = append(out, serviceClassDescriptor(name))
			}
		}
	}
	return out
}

func reachabilityComponentClasses(xmlData *types.XMLAnalysis) []string {
	classes := manifestEntryClasses(xmlData.ManifestSource)
	if len(classes) == 0 {
		for _, group := range [][]string{xmlData.Activities, xmlData.Services, xmlData.Receivers, xmlData.Providers} {
			for _, class := range group {
				classes = append(classes, serviceClassDescriptor(class))
			}
		}
	}
	return classes
}

// Resolve dotted manifest spellings for nested classes only against a class
// definition in the same manifest/code stage. Some manifests use '.' where
// the DEX descriptor for a Java inner class uses '$'.
func resolveManifestComponentClass(known map[string]bool, name string) string {
	if known[name] {
		return name
	}
	// serviceClassDescriptor has normalized both package and inner-class
	// separators to '/'. Substitute only where a real indexed DEX definition
	// confirms the candidate. Bound the combinations for unusually deep names.
	queue := []string{name}
	seen := map[string]bool{name: true}
	for len(queue) > 0 && len(seen) <= 256 {
		current := queue[0]
		queue = queue[1:]
		for slash := strings.LastIndexByte(current, '/'); slash > 0; slash = strings.LastIndexByte(current[:slash], '/') {
			candidate := current[:slash] + "$" + current[slash+1:]
			if known[candidate] {
				return candidate
			}
			if !seen[candidate] && len(seen) < 256 {
				seen[candidate] = true
				queue = append(queue, candidate)
			}
		}
	}
	return name
}

// Direct calls and constructor-triggered framework callbacks are an
// over-approximation. Reflection, JNI and dynamic registration remain unknown.
func buildManifestReachability(r *types.AnalysisResult, indexes ...map[string]*types.FileAnalysis) *types.StaticReachability {
	return buildManifestReachabilityBounded(r, 300000, indexes...)
}

func buildManifestReachabilityBounded(r *types.AnalysisResult, nodeLimit int, indexes ...map[string]*types.FileAnalysis) *types.StaticReachability {
	res := &types.StaticReachability{MethodPaths: map[string][]string{}, Limitations: "Static over-approximation: direct/inherited calls, constructed callback classes and resolved Firebase/AsyncTask/WebView registrations. Callback edges describe possible framework dispatch, not observed execution or data flow. No path found does not prove dead code; reflection, JNI, unresolved receiver types, dynamic registration and missing code may add paths. JNI_OnLoad is a native entry but native edges are not resolved here."}
	files := make(map[string]*types.FileAnalysis, len(r.Files))
	for _, index := range indexes {
		for path, f := range index {
			files[path] = f
		}
	}
	for path, f := range r.Files {
		files[path] = f
	}
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	nodes := map[string]manifestReachabilityNode{}
	bySig := map[string][]string{}
	byClass := map[string][]string{}
	supers := map[string]string{}
	owners := recoveredManifestOwners(r)
	scope := func(path string, f *types.FileAnalysis) string {
		return manifestReachabilityScope(path, f, owners)
	}
	classKey := func(sc, c string) string { return sc + "\x00" + serviceClassDescriptor(c) }
	definedClasses := make(map[string]map[string]bool)
	for _, path := range paths {
		f := files[path]
		if f == nil || f.SmaliClass == nil {
			continue
		}
		sc := scope(path, f)
		if definedClasses[sc] == nil {
			definedClasses[sc] = make(map[string]bool)
		}
		definedClasses[sc][serviceClassDescriptor(f.SmaliClass.Name)] = true
	}
	componentClassesFor := func(xmlData *types.XMLAnalysis, sc string) []string {
		classes := reachabilityComponentClasses(xmlData)
		for i := range classes {
			classes[i] = resolveManifestComponentClass(definedClasses[sc], classes[i])
		}
		return classes
	}
	// Reserve the bounded graph's first nodes for manifest components and the
	// application's own namespace. Alphabetical padding packages must not
	// crowd every entry point out of the graph before traversal even starts.
	componentClasses := map[string]bool{}
	for _, path := range paths {
		if f := files[path]; f != nil && f.XMLData != nil {
			for _, class := range componentClassesFor(f.XMLData, scope(path, f)) {
				componentClasses[classKey(scope(path, f), class)] = true
			}
		}
	}
	// Instruction-validated constant/getter families have no outgoing behavior.
	// Keep any class referenced by real code, inherited by another class or
	// named in the manifest; unreferenced families need no graph nodes. Their
	// declarations and full class/method counts remain in the scan inventory.
	requiredTrivial := map[string]bool{}
	for key := range componentClasses {
		requiredTrivial[key] = true
	}
	for _, path := range paths {
		f := files[path]
		if f == nil || f.SmaliClass == nil || f.TrivialPadding {
			continue
		}
		sc, c := scope(path, f), f.SmaliClass
		requiredTrivial[classKey(sc, c.SuperClass)] = true
		for _, method := range c.Methods {
			for _, call := range method.Invokes {
				requiredTrivial[classKey(sc, call.Class)] = true
			}
		}
	}
	appPrefix := strings.ReplaceAll(r.AppPackage, ".", "/") + "/"
	priority := func(path string) int {
		f := files[path]
		if f == nil || f.SmaliClass == nil {
			return 4
		}
		if f.TrivialPadding {
			return 5
		}
		name := serviceClassDescriptor(f.SmaliClass.Name)
		if componentClasses[classKey(scope(path, f), name)] {
			return 0
		}
		if r.AppPackage != "" && strings.HasPrefix(name, appPrefix) {
			return 1
		}
		if f.IsLibrary && !f.IsAppCode {
			return 3
		}
		return 2
	}
	priorities := make(map[string]int, len(paths))
	for _, path := range paths {
		priorities[path] = priority(path)
	}
	slices.SortStableFunc(paths, func(a, b string) int { return priorities[a] - priorities[b] })
	for _, path := range paths {
		f := files[path]
		if f == nil || f.SmaliClass == nil {
			continue
		}
		sc := scope(path, f)
		c := f.SmaliClass
		supers[classKey(sc, c.Name)] = c.SuperClass
		if f.TrivialPadding && !requiredTrivial[classKey(sc, c.Name)] {
			res.PrunedTrivialMethods += len(c.Methods)
			continue
		}
		for i := range c.Methods {
			m := &c.Methods[i]
			if len(nodes) >= nodeLimit {
				res.Truncated = true
				break
			}
			k := reachKey(path, m)
			leaf := f.IsLibrary && !f.IsAppCode
			nodes[k] = manifestReachabilityNode{path, sc, m, leaf}
			if leaf {
				res.SDKLeafMethods++
			}
			bySig[classKey(sc, c.Name)+"->"+m.Name+"("+m.Params+")"+m.ReturnType] = append(bySig[classKey(sc, c.Name)+"->"+m.Name+"("+m.Params+")"+m.ReturnType], k)
			byClass[classKey(sc, c.Name)] = append(byClass[classKey(sc, c.Name)], k)
		}
	}
	entries := map[string]bool{}
	for _, path := range paths {
		f := files[path]
		if f == nil || f.XMLData == nil {
			continue
		}
		sc := scope(path, f)
		classes := componentClassesFor(f.XMLData, sc)
		for _, c := range classes {
			for depth := 0; c != "" && depth < 32; depth++ {
				for _, k := range byClass[classKey(sc, c)] {
					m := nodes[k].m
					if strings.HasPrefix(m.Name, "on") || m.IsConstructor() || slices.Contains([]string{"attachBaseContext", "attachInfo", "query", "insert", "update", "delete", "getType", "openFile"}, m.Name) {
						entries[k] = true
					}
				}
				c = supers[classKey(sc, c)]
			}
		}
	}
	queue := make([]string, 0, len(entries))
	for k := range entries {
		queue = append(queue, k)
	}
	slices.Sort(queue)
	parent := map[string]string{}
	for _, k := range queue {
		parent[k] = ""
	}
	listenerBindings := newBoundListenerResolver(nodes, files, byClass, bySig, supers)
	at := 0
	for {
		for ; at < len(queue); at++ {
			k := queue[at]
			n := nodes[k]
			if n.leaf {
				continue
			}
			callbacks := registeredReachabilityCallbacks(n.m)
			for _, call := range n.m.Invokes {
				c := serviceClassDescriptor(call.Class)
				targets := []string{}
				for depth := 0; c != "" && depth < 32; depth++ {
					targets = bySig[classKey(n.class, c)+"->"+call.Method+"("+call.Params+")"+call.ReturnType]
					if len(targets) > 0 {
						break
					}
					c = supers[classKey(n.class, c)]
				}
				if len(targets) == 0 {
					res.UnresolvedCalls++
				}
				if call.Method == "<init>" {
					for _, cb := range byClass[classKey(n.class, call.Class)] {
						if slices.Contains([]string{"run", "invoke", "invokeSuspend", "onClick", "onReceive", "onResponse", "onFailure"}, nodes[cb].m.Name) {
							targets = append(targets, cb)
						}
						if nodes[cb].m.Name == "<clinit>" {
							targets = append(targets, cb)
						}
					}
				}
				for _, registration := range callbacks[call.Line] {
					c := registration.class
					if registration.baseClass != "" {
						valid := false
						for depth := 0; c != "" && depth < 32; depth++ {
							if serviceClassDescriptor(c) == registration.baseClass {
								valid = true
								break
							}
							c = supers[classKey(n.class, c)]
						}
						if !valid {
							continue
						}
						c = registration.class
					}
					for depth := 0; c != "" && depth < 32; depth++ {
						for _, cb := range byClass[classKey(n.class, c)] {
							m := nodes[cb].m
							if registration.matches(m) {
								targets = append(targets, cb)
							}
						}
						c = supers[classKey(n.class, c)]
					}
				}
				for _, target := range targets {
					if _, ok := parent[target]; !ok {
						parent[target] = k
						queue = append(queue, target)
					}
				}
			}
		}
		edges, limited := listenerBindings.expand(parent)
		if limited {
			res.Truncated = true
			res.Limitations += " The bounded custom-listener binding analysis reached its resource limit."
		}
		before := len(queue)
		for _, edge := range edges {
			if _, ok := parent[edge.to]; !ok {
				parent[edge.to] = edge.from
				queue = append(queue, edge.to)
			}
		}
		if len(queue) == before {
			break
		}
	}
	res.Methods = len(nodes)
	if res.PrunedTrivialMethods > 0 {
		res.Limitations += fmt.Sprintf(" %d instruction-validated constant/getter methods with no incoming code, inheritance or manifest references were omitted from this graph; class/method scan inventory is preserved.", res.PrunedTrivialMethods)
	}
	res.Entries = len(entries)
	res.Reachable = len(parent)
	for _, path := range sortedFilePaths(r) {
		if !strings.HasSuffix(strings.ToLower(path), ".so") {
			continue
		}
		physical := path
		if !filepath.IsAbs(physical) {
			physical = filepath.Join(r.TargetDir, path)
		}
		e, err := elf.Open(physical)
		if err != nil {
			continue
		}
		symbols, _ := e.DynamicSymbols()
		e.Close()
		for _, symbol := range symbols {
			if symbol.Name == "JNI_OnLoad" && symbol.Section != elf.SHN_UNDEF {
				res.NativeEntries = append(res.NativeEntries, path+"::JNI_OnLoad")
				break
			}
		}
	}
	// Keep paths for methods in reportable files, including alternate witnesses
	// of a rule whose first API occurrence lies in an unused helper.
	reportable := map[string]bool{}
	witnessAPIs := map[string]bool{}
	for _, item := range r.Findings {
		for _, loc := range item.Locations {
			reportable[loc.File] = true
		}
		for _, ev := range item.Evidence {
			if ev.Type == "rule_api_call" {
				if api, ok := strings.CutPrefix(ev.Description, "Matched api_call: "); ok && api != "" {
					witnessAPIs[api] = true
				}
			}
		}
	}
	// A rule may have selected an unused helper in another file. Retain
	// reachable API-bearing methods as candidates without inventing an edge
	// to that helper; linkReachableRuleWitness validates the same condition.
	for _, file := range paths {
		f := files[file]
		if f == nil || f.SmaliClass == nil || f.IsLibrary && !f.IsAppCode {
			continue
		}
		for i := range f.SmaliClass.Methods {
			m := &f.SmaliClass.Methods[i]
			if _, ok := parent[reachKey(file, m)]; ok {
				for _, call := range m.Invokes {
					for api := range witnessAPIs {
						if strings.Contains(call.FullSignature(), api) {
							reportable[file] = true
							break
						}
					}
					if reportable[file] {
						break
					}
				}
			}
			if reportable[file] {
				break
			}
		}
	}
	for _, file := range paths {
		if !reportable[file] {
			continue
		}
		f := files[file]
		if f == nil || f.SmaliClass == nil {
			continue
		}
		for i := range f.SmaliClass.Methods {
			m := &f.SmaliClass.Methods[i]
			k := reachKey(file, m)
			if _, ok := parent[k]; !ok {
				continue
			}
			res.MethodPaths[k] = manifestMethodPath(k, nodes, parent)
		}
	}
	return res
}

func reachLocationMethod(loc finding.Location, m *types.SmaliMethod) bool {
	if loc.Method != "" {
		if loc.Method == m.Name || strings.Contains(loc.Method, "->"+m.Name+"("+m.Params+")") {
			return true
		}
		return false
	}
	return loc.Line > 0 && loc.Line >= m.LineStart && loc.Line <= m.LineEnd
}

func annotateReachability(r *types.AnalysisResult) {
	if r.StaticReachability == nil {
		return
	}
	for i := range r.Findings {
		item := &r.Findings[i]
		linkReachableRuleWitness(r, item)
		item.Reachability = nil
		var unknown bool
		for _, loc := range item.Locations {
			f := r.Files[loc.File]
			if f == nil || f.SmaliClass == nil {
				continue
			}
			for j := range f.SmaliClass.Methods {
				m := &f.SmaliClass.Methods[j]
				if !reachLocationMethod(loc, m) {
					continue
				}
				unknown = true
				if path := r.StaticReachability.MethodPaths[reachKey(loc.File, m)]; len(path) > 0 {
					item.Reachability = &finding.Reachability{Status: "reachable_static", Entry: path[0], Path: path, Limitations: r.StaticReachability.Limitations}
					unknown = false
					break
				}
			}
			if item.Reachability != nil {
				break
			}
		}
		if unknown {
			item.Reachability = &finding.Reachability{Status: "no_static_path_found", Limitations: r.StaticReachability.Limitations}
		}
	}
}
