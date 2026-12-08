package pipeline

import (
	"context"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func (p *Pipeline) recordEmbeddedDownloadRoutes(ctx context.Context, index *embeddedCodeIndex) {
	methods := make(map[string]*devicePostMethod)
	overrides := make(map[string][]*devicePostMethod)
	var ordered []*devicePostMethod
	for _, unit := range index.classes {
		for i := range unit.class.Methods {
			method := &unit.class.Methods[i]
			id := devicePostMethodID(unit.class.Name, method.Name, method.Params, method.ReturnType)
			path := index.source + "#code/" + strings.ReplaceAll(devicePostClass(unit.class.Name), ".", "/") + ".smali"
			node := &devicePostMethod{id: id, path: path, class: unit.class.Name, method: method}
			methods[id] = node
			ordered = append(ordered, node)
			if method.ReturnType == "V" && strings.HasPrefix(method.Params, "L") && strings.Count(method.Params, ";") == 1 {
				for _, base := range append([]string{unit.class.SuperClass}, unit.class.Interfaces...) {
					key := devicePostMethodID(base, method.Name, method.Params, method.ReturnType)
					overrides[key] = append(overrides[key], node)
				}
			}
		}
	}
	const maxRoutes = 16
	seen := make(map[string]bool)
	for _, downloader := range ordered {
		if ctx.Err() != nil || len(seen) == maxRoutes {
			return
		}
		var networkStream, read, write types.Invoke
		for _, call := range downloader.method.Invokes {
			owner := devicePostClass(call.Class)
			switch {
			case call.Method == "getInputStream" && (owner == "java.net.HttpURLConnection" || owner == "java.net.URLConnection"):
				networkStream = call
			case owner == "java.io.InputStream" && call.Method == "read" && strings.HasPrefix(call.Params, "[B"):
				read = call
			case owner == "java.io.RandomAccessFile" && call.Method == "write" && strings.HasPrefix(call.Params, "[B"):
				if len(read.Registers) >= 2 && len(call.Registers) >= 2 && read.Registers[1] == call.Registers[1] {
					write = call
				}
			}
			if networkStream.Line == 0 || write.Line == 0 || call.Line <= write.Line || call.ReturnType != "V" || devicePostClass(call.Params) != devicePostClass(downloader.class) {
				continue
			}
			dispatch := devicePostMethodID(call.Class, call.Method, call.Params, call.ReturnType)
			for _, callback := range overrides[dispatch][:min(len(overrides[dispatch]), 32)] {
				if seen[callback.id] {
					continue
				}
				var rename types.Invoke
				for _, invoke := range callback.method.Invokes {
					if devicePostClass(invoke.Class) == "java.io.File" && invoke.Method == "renameTo" {
						rename = invoke
					}
				}
				if rename.Line == 0 {
					continue
				}
				if route := embeddedRouteToLoader(callback, rename.Line, methods); len(route) != 0 {
					p.recordEmbeddedDownloadRoute(downloader, write, call, callback, rename, route, methods)
					seen[callback.id] = true
					if len(seen) == maxRoutes {
						return
					}
				}
			}
		}
	}
}

func embeddedRouteToLoader(start *devicePostMethod, afterLine int, methods map[string]*devicePostMethod) []devicePostEdge {
	queue := []devicePostRoute{{terminal: start.id}}
	seen := map[string]bool{start.id: true}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, call := range methods[current.terminal].method.Invokes {
			if current.terminal == start.id && call.Line <= afterLine {
				continue
			}
			target := devicePostMethodID(call.Class, call.Method, call.Params, call.ReturnType)
			edge := devicePostEdge{from: current.terminal, to: target, invoke: call}
			if devicePostClass(call.Class) == "dalvik.system.DexClassLoader" && call.Method == "<init>" {
				return append(current.edges, edge)
			}
			if methods[target] != nil && !seen[target] && len(seen) < 64 && len(current.edges) < 5 {
				seen[target] = true
				edges := append(append([]devicePostEdge(nil), current.edges...), edge)
				queue = append(queue, devicePostRoute{terminal: target, edges: edges})
			}
		}
	}
	return nil
}

func (p *Pipeline) recordEmbeddedDownloadRoute(downloader *devicePostMethod, write, dispatch types.Invoke, callback *devicePostMethod, rename types.Invoke, route []devicePostEdge, methods map[string]*devicePostMethod) {
	const summary = "A download writer dispatches a callback whose matching override renames a file and has an application call path to DexClassLoader."
	match := newMatch(types.CategoryDynamicLoad, callback.path, rename.Line, summary, "Download callback → DexClassLoader", false)
	match.ClassName, match.MethodName = callback.class, callback.method.Name
	match.Severity, match.Score = types.SeverityInfo, 0
	match.Metadata = map[string]string{"rule_id": "embedded_code.download_loader_route", "finding_kind": "inventory", "detector": "embedded_code", "title": "Download callback and DEX loader candidate"}
	match.Explanation = &finding.Explanation{Status: "candidate", Summary: summary,
		Limitations: []string{"Callback dispatch, file identity through all calls, integrity checks, and runtime loading remain unverified."}}
	add := func(node *devicePostMethod, call types.Invoke, label string) {
		loc := finding.Location{File: node.path, Line: call.Line, Class: node.class, Method: node.method.Name}
		match.Evidence = append(match.Evidence, finding.NewEvidence("download_loader_route", label, call.Raw, loc))
	}
	add(downloader, write, "File write in download method")
	add(downloader, dispatch, "Callback dispatch site")
	add(callback, rename, "File rename in matching override")
	for _, edge := range route {
		add(methods[edge.from], edge.invoke, "Call along candidate route to the loader")
	}
	p.result.RuleMatches = append(p.result.RuleMatches, match)
}
