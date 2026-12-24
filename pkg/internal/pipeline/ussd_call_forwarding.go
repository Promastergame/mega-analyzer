package pipeline

import (
	"fmt"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

const linkedUSSDForwardingFact = "linked.ussd_call_forwarding"

type ussdMethodNode struct {
	class, file string
	method      *types.SmaliMethod
}

func ussdMethodKey(class, name, params, ret string) string {
	return serviceClassDescriptor(class) + "->" + name + "(" + params + ")" + ret
}

// Link activation-code construction to the USSD API through the same helper
// family, including Kotlin suspend callbacks and R8 API outline wrappers.
// This is a bounded call relationship, not proof of runtime execution or that
// every branch supplies the activation code rather than a status query.
func appendUSSDForwardingFacts(ctx *rules.ConditionContext, result *types.AnalysisResult) {
	// A duplicate class name in an embedded APK is a different program. Do
	// not let its method body supply a sink to the installed outer app (or
	// another recovered stage). Primary sibling DEX files share one scope.
	groups := map[string]*types.AnalysisResult{}
	manifestOwners := recoveredManifestOwners(result)
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil {
			continue
		}
		scope := manifestReachabilityScope(canonicalArtifactPath(result.TargetDir, path), file, manifestOwners)
		if scope == "" {
			scope = path
		}
		if groups[scope] == nil {
			groups[scope] = &types.AnalysisResult{Files: map[string]*types.FileAnalysis{}}
		}
		groups[scope].Files[path] = file
	}
	scopes := make([]string, 0, len(groups))
	for scope := range groups {
		scopes = append(scopes, scope)
	}
	sort.Strings(scopes)
	for _, scope := range scopes {
		appendScopedUSSDForwardingFacts(ctx, groups[scope])
		if ctx.Facts[linkedUSSDForwardingFact] {
			return
		}
	}
}

func appendScopedUSSDForwardingFacts(ctx *rules.ConditionContext, result *types.AnalysisResult) {
	nodes := map[string]ussdMethodNode{}
	classMethods := map[string][]string{}
	owners := map[string]bool{}
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || file.SmaliClass == nil || file.IsLibrary || !file.IsAppCode {
			continue
		}
		class := serviceClassDescriptor(file.SmaliClass.Name)
		for i := range file.SmaliClass.Methods {
			m := &file.SmaliClass.Methods[i]
			key := ussdMethodKey(class, m.Name, m.Params, m.ReturnType)
			nodes[key] = ussdMethodNode{class: class, file: path, method: m}
			classMethods[class] = append(classMethods[class], key)
			for _, s := range m.StringConsts {
				if isForwardingActivationCode(s.Value) {
					owner, _, _ := strings.Cut(class, "$")
					owners[owner] = true
				}
			}
		}
	}
	for _, owner := range sortedKeys(owners) {
		for _, path := range sortedFilePaths(result) {
			fa := result.Files[path]
			if fa == nil || fa.SmaliClass == nil || serviceClassDescriptor(fa.SmaliClass.Name) != owner {
				continue
			}
			for _, start := range classMethods[owner] {
				queue := []string{start}
				seen := map[string]bool{}
				code, api := "", ""
				var codeLine int
				for at := 0; at < len(queue) && at < 256; at++ {
					key := queue[at]
					if seen[key] {
						continue
					}
					seen[key] = true
					n, ok := nodes[key]
					if !ok {
						continue
					}
					for _, s := range n.method.StringConsts {
						if isForwardingActivationCode(s.Value) {
							code = s.Value
							codeLine = s.Line
						}
					}
					if forwardingCallIntentSink(n.method) {
						api = "ACTION_CALL with tel: URI and startActivity at " + n.file + ":" + fmt.Sprint(n.method.LineStart)
					}
					if line, ok := forwardingTelecomTelSink(n.method); ok {
						api = "TelecomManager.placeCall with a resolved tel: URI at " + n.file + ":" + fmt.Sprint(line)
					}
					for _, call := range n.method.Invokes {
						class := serviceClassDescriptor(call.Class)
						if class == "android/telephony/TelephonyManager" && call.Method == "sendUssdRequest" {
							api = "TelephonyManager.sendUssdRequest at " + n.file + ":" + fmt.Sprint(call.Line)
						}
						if class != owner && !strings.HasPrefix(class, owner+"$") && !strings.Contains(class, "$$ExternalSyntheticApiModelOutline") {
							continue
						}
						queue = append(queue, ussdMethodKey(class, call.Method, call.Params, call.ReturnType))
						if call.Method == "<init>" && strings.HasPrefix(class, owner+"$") {
							for _, callback := range classMethods[class] {
								m := nodes[callback].method
								if m.Name == "invokeSuspend" || m.Name == "invoke" || m.Name == "run" {
									queue = append(queue, callback)
								}
							}
						}
					}
				}
				if code != "" && api != "" {
					addRuleSource(ctx, "fact", linkedUSSDForwardingFact, rules.EvidenceSource{File: path, Line: codeLine, Snippet: fmt.Sprintf("Helper call graph rooted at %s includes activation MMI %q and %s (bounded to 256 methods; static relationship only)", start, code, api)})
					return
				}
			}
		}
	}
}

func isForwardingActivationCode(value string) bool {
	value = strings.TrimPrefix(value, "tel:")
	for _, prefix := range []string{"*21*", "**21*", "*61*", "**61*", "*62*", "**62*", "*67*", "**67*", "*004*", "**004*", "*403*"} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func forwardingCallIntentSink(method *types.SmaliMethod) bool {
	action, tel, parse, intent, launch := false, false, false, false, false
	for _, literal := range method.StringConsts {
		action = action || literal.Value == "android.intent.action.CALL"
		tel = tel || strings.HasPrefix(literal.Value, "tel:")
	}
	for _, call := range method.Invokes {
		class := serviceClassDescriptor(call.Class)
		parse = parse || class == "android/net/Uri" && call.Method == "parse"
		intent = intent || class == "android/content/Intent" && (call.Method == "<init>" || call.Method == "setAction")
		launch = launch || call.Method == "startActivity" && strings.Contains(call.Params, "Landroid/content/Intent;")
	}
	return action && tel && parse && intent && launch
}

// TelecomManager.placeCall handles ordinary voice calls too. Accept it as a
// forwarding-capable sink only when its actual Uri argument comes from a
// resolved tel scheme. The caller still requires a linked activation-code
// witness in the same bounded helper graph and APK/stage.
func forwardingTelecomTelSink(method *types.SmaliMethod) (int, bool) {
	stringsByRegister := map[string]string{}
	telURI := map[string]bool{}
	resultTel := false
	for index, raw := range method.Body {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, ".") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, ":") {
			// Do not borrow provenance from an unproven predecessor at a join.
			clear(stringsByRegister)
			clear(telURI)
			resultTel = false
			continue
		}
		if strings.HasPrefix(line, "invoke-") {
			call, ok := parseCryptoInvoke(line)
			if !ok {
				resultTel = false
				continue
			}
			owner := serviceClassDescriptor(call.classDesc)
			if owner == "android/telecom/TelecomManager" && call.method == "placeCall" &&
				strings.Contains(call.raw, "(Landroid/net/Uri;Landroid/os/Bundle;)V") && len(call.registers) == 3 && telURI[call.registers[1]] {
				return method.LineStart + index, true
			}
			resultTel = false
			if owner == "android/net/Uri" && len(call.registers) > 0 {
				argument := stringsByRegister[call.registers[0]]
				resultTel = call.method == "fromParts" && strings.EqualFold(argument, "tel") || call.method == "parse" && strings.HasPrefix(strings.ToLower(argument), "tel:")
			}
			continue
		}
		if reg, ok := moveResultObjectRegister(line); ok {
			delete(stringsByRegister, reg)
			telURI[reg] = resultTel
			resultTel = false
			continue
		}
		resultTel = false
		if strings.HasPrefix(line, "const-string") {
			if reg, value, ok := parseConstStringLine(line); ok {
				stringsByRegister[reg] = value
				delete(telURI, reg)
			}
			continue
		}
		parts := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
		if len(parts) < 2 {
			continue
		}
		op, dest := parts[0], parts[1]
		if strings.HasPrefix(op, "move-object") && len(parts) >= 3 {
			stringsByRegister[dest] = stringsByRegister[parts[2]]
			telURI[dest] = telURI[parts[2]]
			continue
		}
		if strings.HasPrefix(op, "if-") || strings.HasPrefix(op, "goto") || strings.HasPrefix(op, "return") || strings.HasPrefix(op, "iput") || strings.HasPrefix(op, "sput") || strings.HasPrefix(op, "aput") || strings.HasPrefix(op, "monitor") || op == "throw" || op == "check-cast" {
			continue
		}
		delete(stringsByRegister, dest)
		delete(telURI, dest)
	}
	return 0, false
}
