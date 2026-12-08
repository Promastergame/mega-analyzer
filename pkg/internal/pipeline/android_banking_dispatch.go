package pipeline

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

var bankingMethodParam = regexp.MustCompile(`^\.param\s+p([0-9]+)\b`)

func bankingCallRegisters(call types.Invoke) []string {
	joined := strings.Join(call.Registers, " ")
	if strings.Contains(joined, "..") {
		return expandRegisterRange(joined)
	}
	return call.Registers
}

func bankingRetrofitBodyRegister(method *types.SmaliMethod) int {
	write, body := false, -1
	param := -1
	for _, raw := range method.Body {
		line := strings.TrimSpace(raw)
		for _, verb := range []string{"POST", "PUT", "PATCH"} {
			write = write || line == ".annotation runtime Lretrofit2/http/"+verb+";"
		}
		if parts := bankingMethodParam.FindStringSubmatch(line); len(parts) == 2 {
			param, _ = strconv.Atoi(parts[1])
		}
		if line == ".end param" {
			param = -1
		}
		if line == ".annotation runtime Lretrofit2/http/Body;" && param >= 0 {
			body = param
		}
	}
	if !write {
		return -1
	}
	return body
}

func bankingNetworkCall(methods map[string]*bankingMethodNode, call types.Invoke) bool {
	if bankingNetworkSinkInvoke(serviceClassDescriptor(call.Class), call.Method) {
		return true
	}
	if target := methods[bankingInvokeTargetSignature(call)]; target != nil {
		return bankingRetrofitBodyRegister(target.method) >= 0
	}
	return false
}

func namesSMSSynchronization(class, method string) bool {
	name := strings.ToLower(class + " " + method)
	return strings.Contains(name, "sms") && (strings.Contains(name, "sync") || strings.Contains(name, "upload"))
}

func bankingSMSProviderRead(node *bankingMethodNode, call types.Invoke) bool {
	if serviceClassDescriptor(call.Class) != "android/content/ContentResolver" || call.Method != "query" {
		return false
	}
	for _, literal := range node.method.StringConsts {
		value := strings.ToLower(literal.Value)
		if strings.HasPrefix(value, "content://sms") || strings.HasPrefix(value, "content://mms") {
			return true
		}
	}
	for _, field := range node.method.FieldAccesses {
		class := serviceClassDescriptor(field.Class)
		if field.IsRead && field.Field == "CONTENT_URI" && (class == "android/provider/Telephony$Sms" || class == "android/provider/Telephony$Mms" || class == "android/provider/Telephony$MmsSms") {
			return true
		}
	}
	return false
}

// Bounded exact calls plus evidenced framework callback registrations. These
// are possible dispatch edges, not argument-level taint or observed execution.
func bankingWalkWitnesses(root *bankingMethodNode, methods map[string]*bankingMethodNode, predicate func(*bankingMethodNode, types.Invoke) bool) []bankingWitness {
	type step struct {
		node  *bankingMethodNode
		depth int
		chain []bankingWitness
	}
	queue := []step{{node: root}}
	seen := map[string]bool{bankingMethodTargetSignature(root.class.Name, root.method): true}
	byClass := map[string][]*bankingMethodNode{}
	for _, node := range methods {
		class := serviceClassDescriptor(node.class.Name)
		byClass[class] = append(byClass[class], node)
	}
	for _, nodes := range byClass {
		slices.SortFunc(nodes, func(a, b *bankingMethodNode) int {
			return strings.Compare(bankingMethodTargetSignature(a.class.Name, a.method), bankingMethodTargetSignature(b.class.Name, b.method))
		})
	}
	for head := 0; head < len(queue) && head < 512; head++ {
		current := queue[head]
		callbacks := registeredReachabilityCallbacks(current.node.method)
		for _, call := range current.node.method.Invokes {
			loc := finding.Location{File: current.node.path, Class: current.node.class.Name, Method: current.node.method.Name, Line: call.Line}
			chain := append(slices.Clone(current.chain), bankingWitness{loc, call.FullSignature()})
			if predicate(current.node, call) {
				return chain
			}
			if current.depth >= 16 {
				continue
			}
			targets := []*bankingMethodNode{methods[bankingInvokeTargetSignature(call)]}
			var coroutineCallback *bankingMethodNode
			if callback, ok := bankingScheduledCoroutineCallback(current.node, call, methods); ok {
				coroutineCallback = callback
				targets = append(targets, callback)
			}
			targets = append(targets, bankingScheduledWorkerCallbacks(current.node, call, methods)...)
			// Follow only a concrete Runnable resolved at a Handler registration.
			// Constructing an unused inner class is not a dispatch edge.
			if serviceClassDescriptor(call.Class) == "android/os/Handler" {
				for _, callback := range callbacks[call.Line] {
					for _, target := range byClass[serviceClassDescriptor(callback.class)] {
						if callback.matches(target.method) {
							targets = append(targets, target)
						}
					}
				}
			}
			for _, next := range targets {
				if next == nil {
					continue
				}
				id := bankingMethodTargetSignature(next.class.Name, next.method)
				if seen[id] {
					continue
				}
				seen[id] = true
				nextChain := chain
				if next == coroutineCallback {
					nextChain = append(slices.Clone(chain), bankingWitness{loc, "Coroutine callback constructed and passed to dispatcher: " + next.method.FullSignature(next.class.Name)})
				}
				queue = append(queue, step{next, current.depth + 1, nextChain})
			}
		}
	}
	return nil
}

var bankingConstClass = regexp.MustCompile(`^const-class\s+([vp][0-9]+),\s*(L[^;]+;)`)

func bankingObjectPassedBetween(method *types.SmaliMethod, register string, afterLine, beforeLine int, arguments []string) bool {
	if method == nil || len(method.Body) == 0 {
		return false
	}
	aliases := map[string]bool{boundListenerRegister(method, register): true}
	calls := map[int]types.Invoke{}
	for _, call := range method.Invokes {
		calls[call.Line] = call
	}
	pendingBuilder := false
	for index, raw := range method.Body {
		line := method.LineStart + index
		if line <= afterLine || line >= beforeLine {
			continue
		}
		lineText := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		parts := strings.Fields(strings.ReplaceAll(lineText, ",", " "))
		if len(parts) == 0 || strings.HasPrefix(lineText, ".") {
			continue
		}
		if call, ok := calls[line]; ok {
			registers := bankingCallRegisters(call)
			pendingBuilder = len(registers) > 0 && strings.HasPrefix(serviceClassDescriptor(call.Class), "androidx/work/") && strings.Contains(call.ReturnType, "WorkRequest$Builder;") && aliases[boundListenerRegister(method, registers[0])]
			continue
		}
		if len(parts) >= 2 && strings.HasPrefix(parts[0], "move-result") {
			aliases[boundListenerRegister(method, parts[1])] = pendingBuilder
			pendingBuilder = false
			continue
		}
		if len(parts) >= 3 && strings.HasPrefix(parts[0], "move-object") {
			aliases[boundListenerRegister(method, parts[1])] = aliases[boundListenerRegister(method, parts[2])]
			continue
		}
		if strings.HasPrefix(lineText, "check-cast ") {
			continue
		}
		if dest := parseDestRegister(lineText); dest != "" {
			delete(aliases, boundListenerRegister(method, dest))
		}
	}
	for _, arg := range arguments {
		if aliases[boundListenerRegister(method, arg)] {
			return true
		}
	}
	return false
}

// A class literal must feed the WorkRequest constructor in this scheduling
// method, which must also enqueue a work request. Mere Worker presence is not
// a callback edge.
func bankingScheduledWorkerCallbacks(node *bankingMethodNode, call types.Invoke, methods map[string]*bankingMethodNode) []*bankingMethodNode {
	call.Registers = bankingCallRegisters(call)
	c := serviceClassDescriptor(call.Class)
	if call.Method != "<init>" || !strings.HasPrefix(c, "androidx/work/") || !strings.Contains(c, "WorkRequest$Builder") || !strings.HasPrefix(call.Params, "Ljava/lang/Class;") || len(call.Registers) < 2 {
		return nil
	}
	if !bankingWorkRequestEnqueued(node, call) {
		return nil
	}
	class := ""
	for index, raw := range node.method.Body {
		line := node.method.LineStart + index
		if line >= call.Line {
			break
		}
		parts := bankingConstClass.FindStringSubmatch(strings.TrimSpace(raw))
		if len(parts) == 3 && parts[1] == call.Registers[1] {
			class = parts[2]
		} else if parseDestRegister(strings.TrimSpace(raw)) == call.Registers[1] {
			class = ""
		}
	}
	if class == "" {
		return nil
	}
	var out []*bankingMethodNode
	for _, signature := range []string{"->doWork(Lkotlin/coroutines/Continuation;)Ljava/lang/Object;", "->doWork()Landroidx/work/ListenableWorker$Result;", "->startWork()Lcom/google/common/util/concurrent/ListenableFuture;"} {
		if method := methods[class+signature]; method != nil {
			out = append(out, method)
		}
	}
	return out
}

func bankingWorkRequestEnqueued(node *bankingMethodNode, constructor types.Invoke) bool {
	for _, build := range node.method.Invokes {
		if build.Line <= constructor.Line || build.Method != "build" || !strings.HasPrefix(serviceClassDescriptor(build.Class), "androidx/work/") {
			continue
		}
		registers := bankingCallRegisters(build)
		if len(registers) == 0 || !bankingObjectPassedBetween(node.method, constructor.Registers[0], constructor.Line, build.Line, registers[:1]) {
			continue
		}
		request, requestLine := "", 0
		for index, raw := range node.method.Body {
			line := node.method.LineStart + index
			if line <= build.Line {
				continue
			}
			code := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
			if code == "" || strings.HasPrefix(code, ".") {
				continue
			}
			parts := strings.Fields(code)
			if len(parts) == 2 && parts[0] == "move-result-object" {
				request, requestLine = parts[1], line
			}
			break
		}
		if request == "" {
			continue
		}
		for _, enqueue := range node.method.Invokes {
			if enqueue.Line > requestLine && serviceClassDescriptor(enqueue.Class) == "androidx/work/WorkManager" && strings.HasPrefix(enqueue.Method, "enqueue") && bankingObjectPassedBetween(node.method, request, requestLine, enqueue.Line, bankingCallRegisters(enqueue)) {
				return true
			}
		}
	}
	return false
}

func bankingOuterMethods(result *types.AnalysisResult) map[string]*bankingMethodNode {
	methods := map[string]*bankingMethodNode{}
	owners := recoveredManifestOwners(result)
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || !file.IsAppCode || file.IsLibrary || file.SmaliClass == nil || file.SmaliClass.IsLibrary || !bankingOuterFile(result, path, file, owners) {
			continue
		}
		for index := range file.SmaliClass.Methods {
			method := &file.SmaliClass.Methods[index]
			methods[bankingMethodTargetSignature(file.SmaliClass.Name, method)] = &bankingMethodNode{path, file.SmaliClass, method}
		}
	}
	return methods
}

func dispatchedSensitiveC2Witnesses(result *types.AnalysisResult) []bankingWitness {
	return remoteSensitiveDispatchWitnesses(result, "fcm")
}

func remoteSensitiveDispatchWitnesses(result *types.AnalysisResult, transport string) []bankingWitness {
	methods := bankingOuterMethods(result)
	var roots []*bankingMethodNode
	for _, node := range bankingSortedMethods(methods) {
		if transport == "websocket" {
			if node.method.Name == "onMessage" && strings.HasPrefix(node.method.Params, "Lokhttp3/WebSocket;Ljava/lang/String;") && serviceClassDescriptor(node.class.SuperClass) == "okhttp3/WebSocketListener" && bankingWebSocketListenerRegistered(node, methods) {
				roots = append(roots, node)
			}
			continue
		}
		if node.method.Name != "onMessageReceived" || !strings.Contains(node.method.Params, "Lcom/google/firebase/messaging/RemoteMessage;") {
			continue
		}
		for _, call := range node.method.Invokes {
			if serviceClassDescriptor(call.Class) == "com/google/firebase/messaging/RemoteMessage" && call.Method == "getData" {
				roots = append(roots, node)
				break
			}
		}
	}
	slices.SortFunc(roots, func(a, b *bankingMethodNode) int { return strings.Compare(a.path, b.path) })
	for _, root := range roots {
		read := bankingWalkWitnesses(root, methods, bankingSMSProviderRead)
		control := bankingWalkWitnesses(root, methods, func(_ *bankingMethodNode, call types.Invoke) bool {
			class := serviceClassDescriptor(call.Class)
			return class == "android/telephony/SmsManager" && (call.Method == "sendTextMessage" || call.Method == "sendMultipartTextMessage") || class == "android/telephony/TelephonyManager" && call.Method == "sendUssdRequest"
		})
		if transport == "fcm" && len(read) == 0 || len(control) == 0 {
			continue
		}
		network := bankingWalkWitnesses(root, methods, func(_ *bankingMethodNode, call types.Invoke) bool { return bankingNetworkCall(methods, call) })
		if len(network) == 0 {
			continue
		}
		out := []bankingWitness{{finding.Location{File: root.path, Class: root.class.Name, Method: root.method.Name, Line: root.method.LineStart}, transport + " message callback dispatches sensitive SMS/USSD actions through app helpers"}}
		out = append(out, read...)
		out = append(out, control...)
		return append(out, network...)
	}
	return nil
}

func bankingWebSocketListenerRegistered(root *bankingMethodNode, methods map[string]*bankingMethodNode) bool {
	for _, node := range bankingSortedMethods(methods) {
		for _, call := range node.method.Invokes {
			if call.Method != "<init>" || serviceClassDescriptor(call.Class) != serviceClassDescriptor(root.class.Name) {
				continue
			}
			registers := bankingCallRegisters(call)
			if len(registers) == 0 {
				continue
			}
			for _, later := range node.method.Invokes {
				if later.Line <= call.Line || serviceClassDescriptor(later.Class) != "okhttp3/OkHttpClient" || later.Method != "newWebSocket" {
					continue
				}
				arguments := bankingCallRegisters(later)
				if len(arguments) >= 3 && bankingObjectPassedBetween(node.method, registers[0], call.Line, later.Line, arguments[2:3]) {
					return true
				}
			}
		}
	}
	return false
}

func promoteDispatchedC2Rules(results []rules.RuleEvaluationResult, result *types.AnalysisResult) []rules.RuleEvaluationResult {
	byTransport := map[string][]bankingWitness{}
	for i := range results {
		res := &results[i]
		if res.RuleID != "bank_c2_firebase" && res.RuleID != "c2_websocket" && res.RuleID != "bank_c2_websocket_realtime" {
			continue
		}
		transport := "websocket"
		if res.RuleID == "bank_c2_firebase" {
			transport = "fcm"
		}
		witnesses, checked := byTransport[transport]
		if !checked {
			witnesses = remoteSensitiveDispatchWitnesses(result, transport)
			byTransport[transport] = witnesses
		}
		if len(witnesses) == 0 {
			continue
		}
		res.Severity, res.Score, res.FindingKind = "high", max(res.Score, 80), "malware"
		channel := "WebSocket"
		if transport == "fcm" {
			channel = "Firebase"
		}
		res.RuleName = channel + " command dispatch to sensitive SMS/USSD actions"
		res.Tags = slices.DeleteFunc(slices.Clone(res.Tags), func(tag string) bool { return tag == "api_observation" })
		for _, tag := range []string{"c2", "remote_control"} {
			if !slices.Contains(res.Tags, tag) {
				res.Tags = append(res.Tags, tag)
			}
		}
		res.Message = "A bounded app call graph from this " + channel + " message callback reaches sensitive SMS/USSD control and network writes; inbox collection is included when reached. These are remote-control capabilities; argument-level data flow, authorization and observed execution remain unverified."
		for _, witness := range witnesses {
			loc := witness.location
			res.Evidence = append(res.Evidence, rules.ConditionEvidence{Type: "fact", Expected: "linked.remote_sensitive_dispatch", Observed: witness.value, Source: rules.EvidenceSource{File: loc.File, Line: loc.Line, Class: loc.Class, Method: loc.Method, Snippet: witness.value}})
		}
	}
	return results
}

func governmentPaymentImpersonationEvidence(result *types.AnalysisResult, manifest *axml.Manifest, signals bankingCodeSignals) []bankingWitness {
	label := manifest.Application.Label
	for _, file := range result.Files {
		if file == nil || canonicalArtifactPath(result.TargetDir, file.Path) != "AndroidManifest.xml" {
			continue
		}
		for _, match := range file.Matches {
			if match.Category == types.CategoryManifestInfo && (match.Context == "Application label" || match.Text == "Application label") {
				label = match.Pattern
			}
		}
	}
	if !strings.Contains(strings.ToLower(label), "mparivahan") || manifest.Package == "com.nic.mparivahan" || len(signals.smsRead)+len(signals.sms) == 0 {
		return nil
	}
	owners := recoveredManifestOwners(result)
	var pin, card, portal []bankingWitness
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || !file.IsAppCode || file.IsLibrary || file.SmaliClass == nil || file.SmaliClass.IsLibrary || !bankingOuterFile(result, path, file, owners) {
			continue
		}
		class := file.SmaliClass
		activity := ""
		// The profile recognizer also accepts helpers named after an activity.
		// A screen witness must identify the activity itself, not its lambdas.
		if !strings.Contains(class.Name, "$") {
			activity = canonicalUPIActivityName(class.Name)
		}
		loc := finding.Location{File: path, Class: class.Name}
		if activity == "UpIPinActivity" {
			pin = append(pin, bankingWitness{loc, "UPI PIN screen: " + class.Name})
		}
		if activity == "CardPaymentActivity" {
			card = append(card, bankingWitness{loc, "Card payment screen: " + class.Name})
		}
		for _, field := range class.Fields {
			if field.Type != "Ljava/lang/String;" {
				continue
			}
			value := field.Value
			if decoded, err := strconv.Unquote(value); err == nil {
				value = decoded
			}
			if isOfficialChallanPortalURL(value) {
				l := loc
				l.Line = field.Line
				portal = append(portal, bankingWitness{l, value})
			}
		}
		for _, method := range class.Methods {
			for _, literal := range method.StringConsts {
				if isOfficialChallanPortalURL(literal.Value) {
					l := loc
					l.Method, l.Line = method.Name, literal.Line
					portal = append(portal, bankingWitness{l, literal.Value})
				}
			}
		}
	}
	if len(pin) == 0 || len(card) == 0 || len(portal) == 0 {
		return nil
	}
	out := []bankingWitness{{finding.Location{File: "AndroidManifest.xml"}, fmt.Sprintf("Government-service label %q in unofficial package %s; official mParivahan package is com.nic.mparivahan", label, manifest.Package)}}
	out = append(out, pin[0], card[0], portal[0])
	return out
}

func isOfficialChallanPortalURL(value string) bool {
	portal, err := url.Parse(value)
	return err == nil && strings.EqualFold(portal.Scheme, "https") && portal.User == nil && strings.EqualFold(portal.Hostname(), "echallan.parivahan.gov.in") && (portal.Port() == "" || portal.Port() == "443")
}

func bankingSortedMethods(methods map[string]*bankingMethodNode) []*bankingMethodNode {
	keys := make([]string, 0, len(methods))
	for key := range methods {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	out := make([]*bankingMethodNode, 0, len(keys))
	for _, key := range keys {
		out = append(out, methods[key])
	}
	return out
}
