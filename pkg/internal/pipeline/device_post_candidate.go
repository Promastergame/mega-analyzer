package pipeline

import (
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

type devicePostMethod struct {
	id, path, class string
	method          *types.SmaliMethod
	source          *types.Invoke
	post            []types.Invoke
}

type devicePostEdge struct {
	from, to string
	invoke   types.Invoke
}

type devicePostRoute struct {
	terminal string
	edges    []devicePostEdge
}

const (
	devicePostTerminalLimit = 128
	devicePostPairLimit     = 4096
	devicePostAncestorLimit = 256
)

type devicePostWorkStats struct {
	sourceTerminals, postTerminals, pairEvaluations int
}

// devicePostCandidates is a bounded structural check, deliberately separate
// from taint analysis. It requires real API invokes, exact application method
// calls and a local move-result register passed into the POST-capable branch.
// It does not claim that a wrapper returns a device ID or sends it as a body.
func devicePostCandidates(result *types.AnalysisResult) []finding.Finding {
	return devicePostCandidatesWithStats(result, nil)
}

func devicePostCandidatesWithStats(result *types.AnalysisResult, stats *devicePostWorkStats) []finding.Finding {
	if result == nil {
		return nil
	}
	nodes := make(map[string]*devicePostMethod)
	for path, file := range result.Files {
		if file == nil || file.SmaliClass == nil {
			continue
		}
		class := file.SmaliClass
		for i := range class.Methods {
			method := &class.Methods[i]
			id := devicePostMethodID(class.Name, method.Name, method.Params, method.ReturnType)
			node := &devicePostMethod{id: id, path: path, class: class.Name, method: method}
			for j := range method.Invokes {
				invoke := &method.Invokes[j]
				if devicePostClass(invoke.Class) == "android.telephony.TelephonyManager" &&
					invoke.ReturnType == "Ljava/lang/String;" && invoke.Params == "" {
					switch invoke.Method {
					case "getDeviceId", "getImei", "getMeid", "getSubscriberId":
						node.source = invoke
					}
				}
			}
			node.post = devicePostAPIs(method)
			nodes[id] = node
		}
	}
	parents := make(map[string][]devicePostEdge)
	keys := make([]string, 0, len(nodes))
	for id := range nodes {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, id := range keys {
		for _, invoke := range nodes[id].method.Invokes {
			target := devicePostMethodID(invoke.Class, invoke.Method, invoke.Params, invoke.ReturnType)
			if nodes[target] != nil {
				parents[target] = append(parents[target], devicePostEdge{from: id, to: target, invoke: invoke})
			}
		}
	}
	sourceRoutes, postRoutes := make(map[string][]devicePostRoute), make(map[string][]devicePostRoute)
	work := devicePostWorkStats{}
	for _, id := range keys {
		if nodes[id].source != nil && work.sourceTerminals < devicePostTerminalLimit {
			devicePostAncestors(id, parents, sourceRoutes)
			work.sourceTerminals++
		}
		if len(nodes[id].post) != 0 && work.postTerminals < devicePostTerminalLimit {
			devicePostAncestors(id, parents, postRoutes)
			work.postTerminals++
		}
	}
	type candidate struct {
		anchor       string
		source, post devicePostRoute
	}
	best := make(map[string]candidate)
pairSearch:
	for _, anchor := range keys {
		for _, source := range sourceRoutes[anchor] {
			if len(source.edges) == 0 {
				continue
			}
			for _, post := range postRoutes[anchor] {
				if work.pairEvaluations == devicePostPairLimit {
					break pairSearch
				}
				work.pairEvaluations++
				if len(post.edges) == 0 || source.terminal == post.terminal ||
					!devicePostLocalArgument(nodes[anchor].method, source.edges[0].invoke, post.edges[0].invoke) {
					continue
				}
				key := source.terminal + "\x00" + post.terminal
				old, exists := best[key]
				if !exists || len(source.edges)+len(post.edges) < len(old.source.edges)+len(old.post.edges) {
					best[key] = candidate{anchor: anchor, source: source, post: post}
				}
			}
		}
	}
	if stats != nil {
		*stats = work
	}
	pairs := make([]string, 0, len(best))
	for pair := range best {
		pairs = append(pairs, pair)
	}
	sort.Strings(pairs)
	var items []finding.Finding
	for _, pair := range pairs {
		if len(items) == 24 {
			break
		}
		match := best[pair]
		anchor, source, post := nodes[match.anchor], nodes[match.source.terminal], nodes[match.post.terminal]
		location := finding.Location{File: anchor.path, Line: match.source.edges[0].invoke.Line, Class: anchor.class, Method: anchor.method.Name}
		description := "A caller passes a locally returned value from an identifier-capable call branch into an HTTP POST-capable call branch. This is a candidate for manual data-use review; end-to-end identifier-to-request-body flow is not established."
		item := finding.FromLegacy(finding.LegacyInput{RuleID: "privacy.device_identifier_http_post_candidate",
			Detector: "structured_call_context", Kind: finding.KindInventory, Category: string(types.CategoryDeviceIdentifierObservation),
			Title: "Device identifier and HTTP POST candidate", Description: description, Severity: "info", Confidence: 0.6,
			EvidenceType: "candidate_call_context", Evidence: match.anchor + " -> " + match.post.terminal, Location: location})
		item.Explanation = &finding.Explanation{Status: "candidate", Summary: description,
			Conditions:  []string{"Actual TelephonyManager identifier invoke and HTTP POST/output APIs are present.", "Exact application-call paths (at most three calls per branch) share a caller that passes a move-result register into the POST-capable branch."},
			Limitations: []string{"Interprocedural return/argument provenance, JSON mutations, request-body contents, branch execution, runtime grants and actual network transmission are not established.", "Text references or a generic OutputStream.write alone do not satisfy this observation.", "This bounded candidate check is not exhaustive: it selects at most 128 identifier endpoints and 128 POST endpoints in sorted method order, explores at most 256 ancestors per endpoint and evaluates at most 4096 branch pairs; at most 24 candidate groups are retained."},
			NextChecks:  []string{"Trace the cited return value through wrappers, serialization and the specific network request body."}}
		item.Evidence = nil
		add := func(node *devicePostMethod, invoke types.Invoke, kind, description string) {
			loc := finding.Location{File: node.path, Line: invoke.Line, Class: node.class, Method: node.method.Name}
			item.Locations = append(item.Locations, loc)
			item.Evidence = append(item.Evidence, finding.NewEvidence(kind, description, invoke.Raw, loc))
		}
		add(source, *source.source, "identifier_api", "Identifier API endpoint of the source-capable branch.")
		serialized := false
		for _, edge := range match.source.edges {
			node := nodes[edge.from]
			for _, put := range node.method.Invokes {
				if put.FullSignature() == "org.json.JSONObject->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;" &&
					len(put.Registers) == 3 && resultReachesLocalObjectArgument(node.method, edge.invoke, put, put.Registers[2]) {
					add(node, put, "json_value_operand", "The result of the cited identifier wrapper is passed as the JSON field value.")
					serialized = true
				}
			}
		}
		if serialized {
			item.Explanation.Conditions = append(item.Explanation.Conditions, "The return register of the identifier wrapper is the value operand of JSONObject.put.")
			item.Explanation.Limitations[0] = "The JSON write site is identified. The wrapper return on all branches, serialization of that object into the POST body, runtime grants and actual transmission remain unresolved."
		}
		for _, edge := range append(append([]devicePostEdge(nil), match.source.edges...), match.post.edges...) {
			add(nodes[edge.from], edge.invoke, "candidate_call_context", "Exact invoke in a candidate call branch; not a proven data-flow transition.")
		}
		for _, invoke := range post.post {
			add(post, invoke, "network_post_api", "HTTP POST/output API in the destination-capable branch.")
		}
		items = append(items, item)
	}
	items = finding.Dedupe(items)
	for i := range items {
		items[i].Occurrences = 1 // multiple identifier APIs enrich one caller/POST candidate
	}
	return items
}

// DEX commonly moves high registers into low ones to fit a non-range invoke.
// Preserve those object aliases within a straight-line instruction interval.
func resultReachesLocalObjectArgument(method *types.SmaliMethod, source, destination types.Invoke, argument string) bool {
	if source.Line >= destination.Line || argument == "" {
		return false
	}
	start := max(0, source.Line-method.LineStart+1)
	end := min(len(method.Body), destination.Line-method.LineStart)
	for i := start; i < end; i++ {
		if strings.HasPrefix(strings.TrimSpace(method.Body[i]), ":") {
			return false
		}
	}
	aliases := make(map[string]bool)
	pending := true
	for _, ins := range method.Instructions {
		if ins.Line <= source.Line || ins.Line >= destination.Line {
			continue
		}
		if pending {
			if ins.Opcode != "move-result-object" {
				return false
			}
			aliases[parseDestRegister(ins.Raw)] = true
			pending = false
			continue
		}
		if strings.HasPrefix(ins.Opcode, "if-") || strings.HasPrefix(ins.Opcode, "goto") || strings.Contains(ins.Opcode, "switch") ||
			strings.HasPrefix(ins.Opcode, "return") || ins.Opcode == "throw" || ins.Opcode == "move-exception" {
			return false
		}
		dest := parseDestRegister(ins.Raw)
		if strings.HasPrefix(ins.Opcode, "move-object") {
			parts := strings.Fields(strings.ReplaceAll(ins.Raw, ",", ""))
			aliases[dest] = len(parts) >= 3 && aliases[parts[2]]
		} else if dest != "" && ins.Opcode != "check-cast" {
			delete(aliases, dest)
		}
	}
	return !pending && aliases[argument]
}

// Each terminal expands a fixed number of real call ancestors. Shared callers
// are candidate context only; unrelated whole-APK API co-occurrence is ignored.
func devicePostAncestors(terminal string, parents map[string][]devicePostEdge, dst map[string][]devicePostRoute) {
	type visit struct {
		id    string
		route devicePostRoute
	}
	queue := []visit{{id: terminal, route: devicePostRoute{terminal: terminal}}}
	seen := map[string]bool{terminal: true}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		dst[current.id] = append(dst[current.id], current.route)
		if len(current.route.edges) == 3 {
			continue
		}
		for _, edge := range parents[current.id] {
			if len(seen) == devicePostAncestorLimit {
				break
			}
			if seen[edge.from] {
				continue
			}
			seen[edge.from] = true
			edges := append([]devicePostEdge{edge}, current.route.edges...)
			queue = append(queue, visit{id: edge.from, route: devicePostRoute{terminal: terminal, edges: edges}})
		}
	}
}

func devicePostClass(class string) string {
	if strings.HasPrefix(class, "L") && strings.HasSuffix(class, ";") {
		class = class[1 : len(class)-1]
	}
	return strings.ReplaceAll(class, "/", ".")
}

func devicePostMethodID(class, name, params, result string) string {
	return devicePostClass(class) + "->" + name + "(" + params + ")" + result
}

func devicePostAPIs(method *types.SmaliMethod) []types.Invoke {
	var post, output, write *types.Invoke
	for i := range method.Invokes {
		invoke := &method.Invokes[i]
		class := devicePostClass(invoke.Class)
		if class == "java.net.HttpURLConnection" || class == "javax.net.ssl.HttpsURLConnection" {
			if invoke.Method == "setRequestMethod" && len(invoke.Registers) == 2 && devicePostStringArg(method, *invoke) == "POST" {
				post = invoke
			}
			if invoke.Method == "getOutputStream" {
				output = invoke
			}
		}
		if (class == "java.io.OutputStream" || class == "java.io.DataOutputStream") && invoke.Method == "write" {
			write = invoke
		}
	}
	if post == nil || output == nil || write == nil || len(output.Registers) == 0 ||
		post.Registers[0] != output.Registers[0] || post.Line <= 0 || post.Line >= output.Line || output.Line >= write.Line ||
		!devicePostSameConnection(method, *post, *output) || !devicePostNetworkWrite(method, *output, *write) {
		return nil
	}
	return []types.Invoke{*post, *output, *write}
}

// Reusing a register name is not object identity. Keep the POST/output link
// only along a forward, straight-line interval without rebinding its receiver.
func devicePostSameConnection(method *types.SmaliMethod, post, output types.Invoke) bool {
	receiver := post.Registers[0]
	for _, ins := range method.Instructions {
		if ins.Line <= post.Line || ins.Line >= output.Line {
			continue
		}
		if strings.HasPrefix(ins.Opcode, "if-") || strings.HasPrefix(ins.Opcode, "goto") ||
			strings.Contains(ins.Opcode, "switch") || strings.HasPrefix(ins.Opcode, "return") || ins.Opcode == "throw" {
			return false
		}
		if strings.HasPrefix(ins.Opcode, "invoke-") || strings.HasPrefix(ins.Opcode, "iput") ||
			strings.HasPrefix(ins.Opcode, "sput") || strings.HasPrefix(ins.Opcode, "aput") || strings.HasPrefix(ins.Opcode, "monitor-") {
			continue
		}
		if parseDestRegister(ins.Raw) == receiver {
			return false
		}
	}
	return true
}

func devicePostNetworkWrite(method *types.SmaliMethod, output, write types.Invoke) bool {
	aliases := make(map[string]bool)
	pending := true
	byLine := make(map[int]types.Invoke, len(method.Invokes))
	for _, invoke := range method.Invokes {
		byLine[invoke.Line] = invoke
	}
	for _, ins := range method.Instructions {
		if ins.Line <= output.Line || ins.Line > write.Line {
			continue
		}
		if pending {
			if ins.Opcode != "move-result-object" {
				return false
			}
			aliases[parseDestRegister(ins.Raw)] = true
			pending = false
			continue
		}
		if strings.HasPrefix(ins.Opcode, "if-") || strings.HasPrefix(ins.Opcode, "goto") || strings.Contains(ins.Opcode, "switch") {
			return false
		}
		if ins.Line == write.Line {
			return len(write.Registers) > 0 && aliases[write.Registers[0]]
		}
		if invoke, ok := byLine[ins.Line]; ok {
			class := devicePostClass(invoke.Class)
			if invoke.Method == "<init>" && len(invoke.Registers) == 2 &&
				(class == "java.io.DataOutputStream" || class == "java.io.BufferedOutputStream") && aliases[invoke.Registers[1]] {
				aliases[invoke.Registers[0]] = true
			}
			continue
		}
		dest := parseDestRegister(ins.Raw)
		if ins.Opcode == "move-object" || strings.HasPrefix(ins.Opcode, "move-object/") {
			parts := strings.Split(ins.Raw, ",")
			aliases[dest] = len(parts) == 2 && aliases[strings.TrimSpace(parts[1])]
		} else if dest != "" && !strings.HasPrefix(ins.Opcode, "iput") && !strings.HasPrefix(ins.Opcode, "sput") && !strings.HasPrefix(ins.Opcode, "aput") {
			delete(aliases, dest)
		}
	}
	return false
}

func devicePostStringArg(method *types.SmaliMethod, call types.Invoke) string {
	if len(call.Registers) == 0 {
		return ""
	}
	register := call.Registers[len(call.Registers)-1]
	for i := len(method.Instructions) - 1; i >= 0; i-- {
		ins := method.Instructions[i]
		if ins.Line >= call.Line {
			continue
		}
		if strings.HasPrefix(ins.Opcode, "if-") || strings.HasPrefix(ins.Opcode, "goto") || strings.Contains(ins.Opcode, "switch") {
			return "" // do not join a literal through unresolved control flow
		}
		if parseDestRegister(ins.Raw) != register {
			continue
		}
		if strings.HasPrefix(ins.Opcode, "const-string") {
			_, value, ok := parseConstStringLine(ins.Raw)
			if ok {
				return value
			}
		}
		return ""
	}
	return ""
}

func devicePostLocalArgument(method *types.SmaliMethod, source, destination types.Invoke) bool {
	// The first register of an instance call is its receiver, not a data argument.
	start := 1
	if destination.Type == types.InvokeStatic {
		start = 0
	}
	register := directInvokeResultRegister(method, source, destination)
	for _, argument := range destination.Registers[min(start, len(destination.Registers)):] {
		if register != "" && argument == register {
			return true
		}
	}
	return false
}

// directInvokeResultRegister follows a single, unrebound local result to another call.
func directInvokeResultRegister(method *types.SmaliMethod, source, destination types.Invoke) string {
	if source.Line >= destination.Line || source.ReturnType == "V" {
		return ""
	}
	register := ""
	for _, ins := range method.Instructions {
		if ins.Line <= source.Line || ins.Line >= destination.Line {
			continue
		}
		if register == "" {
			if !strings.HasPrefix(ins.Opcode, "move-result") {
				return ""
			}
			register = parseDestRegister(ins.Raw)
			continue
		}
		if strings.HasPrefix(ins.Opcode, "if-") || strings.HasPrefix(ins.Opcode, "goto") || strings.Contains(ins.Opcode, "switch") {
			return ""
		}
		if !strings.HasPrefix(ins.Opcode, "invoke-") && parseDestRegister(ins.Raw) == register {
			return ""
		}
	}
	return register
}
