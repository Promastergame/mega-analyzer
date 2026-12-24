package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const payloadInvokeEvidence = "payload_reflective_invoke"

type payloadInvocation struct {
	target                         string
	load, instance, lookup, invoke *types.Invoke
}

func hasPayloadInvocation(evidence []finding.Evidence) bool {
	for _, ev := range evidence {
		if ev.Type != payloadInvokeEvidence || ev.Location.File == "" || ev.Location.Method == "" {
			continue
		}
		var load, instance, lookup int
		for _, step := range evidence {
			if step.Location.File != ev.Location.File || step.Location.Method != ev.Location.Method || step.Location.Line <= 0 ||
				step.Location.Line >= ev.Location.Line || step.Snippet == "" {
				continue
			}
			switch step.Type {
			case "loader_target":
				load = step.Location.Line
			case "loader_instantiation":
				instance = step.Location.Line
			case "payload_method_lookup":
				lookup = step.Location.Line
			}
		}
		if load > 0 && instance > load && lookup > load {
			return true
		}
	}
	return false
}

// Anchor the proof to a loadClass site actually cited by the rule, including
// its overload and file. Other methods in the class cannot upgrade this match.
func matchedPayloadInvocation(file *types.FileAnalysis, match *types.Match) (*payloadInvocation, finding.Location) {
	if file == nil || file.IsLibrary || !file.IsAppCode || file.SmaliClass == nil {
		return nil, finding.Location{}
	}
	cited := map[int]bool{match.Line: true}
	for _, ev := range match.Evidence {
		if ev.Type == "rule_api_call" && ev.Location.File == match.File {
			cited[ev.Location.Line] = true
		}
	}
	for i := range file.SmaliClass.Methods {
		method := &file.SmaliClass.Methods[i]
		if match.MethodName != "" && method.Name != match.MethodName {
			continue
		}
		for j := range method.Invokes {
			call := &method.Invokes[j]
			if cited[call.Line] && call.Method == "loadClass" && hasDexConstructor(method, *call) {
				if chain := tracePayloadInvocation(method, call); chain != nil {
					return chain, finding.Location{File: match.File, Method: method.Name, Class: file.SmaliClass.Name}
				}
			}
		}
	}
	return nil, finding.Location{}
}

func hasDexConstructor(method *types.SmaliMethod, load types.Invoke) bool {
	if len(load.Registers) != 2 {
		return false
	}
	for _, ctor := range method.Invokes {
		if ctor.Type == types.InvokeDirect && ctor.Line < load.Line && devicePostClass(ctor.Class) == "dalvik.system.DexClassLoader" &&
			ctor.Method == "<init>" && len(ctor.Registers) > 0 && ctor.Registers[0] == load.Registers[0] {
			// A null check can skip the lookup. On its fall-through path the
			// register still holds the constructed loader. Check every other
			// instruction for reassignment or an unresolved control transfer.
			window := types.SmaliMethod{}
			for _, ins := range method.Instructions {
				if ins.Line <= ctor.Line || ins.Line >= load.Line || (ins.Opcode == "if-eqz" && parseDestRegister(ins.Raw) == load.Registers[0]) {
					continue
				}
				window.Instructions = append(window.Instructions, ins)
			}
			if devicePostSameConnection(&window, ctor, load) {
				return true
			}
		}
	}
	return false
}

// Trace the receivers of the reflective calls within one basic block. Each
// retained register holds a result of this particular literal class lookup.
func tracePayloadInvocation(method *types.SmaliMethod, load *types.Invoke) *payloadInvocation {
	if load.Type != types.InvokeVirtual || load.Method != "loadClass" ||
		load.Params != "Ljava/lang/String;" || load.ReturnType != "Ljava/lang/Class;" || len(load.Registers) != 2 {
		return nil
	}
	switch devicePostClass(load.Class) {
	case "dalvik.system.DexClassLoader":
	case "java.lang.ClassLoader":
		if !hasDexConstructor(method, *load) {
			return nil
		}
	default:
		return nil
	}
	start, end := method.LineStart, method.LineEnd+1
	for _, label := range method.Labels {
		if label.Line <= load.Line {
			start = max(start, label.Line)
		} else {
			end = min(end, label.Line)
		}
	}
	block := *method
	for i, ins := range method.Instructions {
		if ins.Line >= start {
			block.Instructions = method.Instructions[i:]
			break
		}
	}
	target := devicePostStringArg(&block, *load)
	if target == "" || strings.ContainsAny(target, "\r\n") {
		return nil
	}
	calls := make(map[int]*types.Invoke)
	for i := range method.Invokes {
		call := &method.Invokes[i]
		if call.Line > load.Line && call.Line < end {
			calls[call.Line] = call
		}
	}
	regs := make(map[string]*types.Invoke)
	pending := load
	for _, ins := range block.Instructions {
		if ins.Line <= load.Line {
			continue
		}
		op := ins.Opcode
		if ins.Line >= end || strings.HasPrefix(op, "if-") || strings.HasPrefix(op, "goto") ||
			strings.Contains(op, "switch") || strings.HasPrefix(op, "return") || op == "throw" {
			break
		}
		if op == "move-result-object" {
			regs[parseDestRegister(ins.Raw)] = pending
			pending = nil
			continue
		}
		pending = nil
		if call := calls[ins.Line]; call != nil {
			if call.Type != types.InvokeVirtual || len(call.Registers) == 0 {
				continue
			}
			receiver := regs[call.Registers[0]]
			switch devicePostClass(call.Class) {
			case "java.lang.Class":
				instance := call.Method == "newInstance" && call.Params == "" && call.ReturnType == "Ljava/lang/Object;"
				lookup := (call.Method == "getMethod" || call.Method == "getDeclaredMethod") &&
					call.Params == "Ljava/lang/String;[Ljava/lang/Class;" && call.ReturnType == "Ljava/lang/reflect/Method;"
				if receiver == load && (instance || lookup) {
					pending = call
				}
			case "java.lang.reflect.Method":
				if call.Method == "invoke" && call.Params == "Ljava/lang/Object;[Ljava/lang/Object;" &&
					call.ReturnType == "Ljava/lang/Object;" && len(call.Registers) == 3 && receiver != nil &&
					(receiver.Method == "getMethod" || receiver.Method == "getDeclaredMethod") {
					if obj := regs[call.Registers[1]]; obj != nil && obj.Method == "newInstance" {
						return &payloadInvocation{target, load, obj, receiver, call}
					}
				}
			}
			continue
		}
		// Stores and casts read their first register without rebinding it.
		if op == "check-cast" || strings.HasPrefix(op, "aput") || strings.HasPrefix(op, "iput") ||
			strings.HasPrefix(op, "sput") || strings.HasPrefix(op, "monitor-") {
			continue
		}
		dest := parseDestRegister(ins.Raw)
		if op == "move-object" || strings.HasPrefix(op, "move-object/") {
			_, from, _ := strings.Cut(ins.Raw, ",")
			regs[dest] = regs[strings.TrimSpace(from)]
		} else {
			delete(regs, dest)
		}
	}
	return nil
}

func (chain *payloadInvocation) evidence(loc finding.Location) []finding.Evidence {
	evidence := func(kind, description, snippet string, call *types.Invoke) finding.Evidence {
		loc.Line = call.Line
		return finding.NewEvidence(kind, description, snippet, loc)
	}
	return []finding.Evidence{
		evidence("loader_target", "Literal class name passed to DexClassLoader.loadClass", chain.target, chain.load),
		evidence("loader_instantiation", "Class.newInstance uses the result of loadClass", chain.instance.Raw, chain.instance),
		evidence("payload_method_lookup", "Method resolved on the loaded class", chain.lookup.Raw, chain.lookup),
		evidence(payloadInvokeEvidence, "Resolved method invoked on the instance of the loaded class", chain.invoke.Raw, chain.invoke),
	}
}
