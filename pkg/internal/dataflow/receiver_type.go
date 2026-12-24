package dataflow

import "strings"

// String is final: its Object.toString call cannot dispatch to an unrelated
// application data class. Restrict dispatch only when every reaching value is
// a String. Unknown CharSequence/Object values retain the ordinary CHA path.
func (s *sliceState) finalStringRegister(signature string, before int, register string, depth int, visiting map[registerTraceQuery]bool) bool {
	if depth > 24 || s.sliceStopped() || register == "" {
		return false
	}
	s.steps++
	s.sinkSteps++
	key := registerTraceQuery{signature: signature, before: before, register: register}
	if visiting[key] {
		return false
	}
	visiting[key] = true
	defer delete(visiting, key)
	method, ok := s.methods[signature]
	if !ok {
		return false
	}
	defs, complete := s.reachingDefinitions(signature, before, register)
	if !complete || s.cfg(signature).incomplete {
		return false
	}
	if defs.entry {
		param, ok := parameterForRegister(method, register)
		types := paramDescriptors(method.Params)
		if !ok || param < 0 || param >= len(types) || types[param] != "Ljava/lang/String;" {
			return false
		}
	}
	if !defs.entry && len(defs.indices) == 0 {
		return false
	}
	for _, id := range defs.indices {
		n := s.cfg(signature).nodes[id]
		if n == nil {
			return false
		}
		f := n.fields
		switch {
		case strings.HasPrefix(n.op, "const-string"):
			continue
		case n.op == "check-cast" && len(f) >= 3:
			if f[2] == "Ljava/lang/String;" {
				continue
			}
			if !s.finalStringRegister(signature, id-1, register, depth+1, visiting) {
				return false
			}
		case strings.HasPrefix(n.op, "move-object") && len(f) >= 3:
			if !s.finalStringRegister(signature, id-1, f[2], depth+1, visiting) {
				return false
			}
		case strings.HasPrefix(n.op, "move-result"):
			at, call, found := s.previousInvoke(method.Body, id-1)
			if !found {
				return false
			}
			if strings.HasSuffix(call.signature, ")Ljava/lang/String;") {
				continue
			}
			// Kotlin trim(CharSequence) uses subSequence; a String receiver's
			// subSequence is also a String. Other CharSequence implementations
			// do not establish this final-type bound.
			trim := call.signature == "Lkotlin/text/StringsKt;->trim(Ljava/lang/CharSequence;)Ljava/lang/CharSequence;" || call.signature == "Lkotlin/text/StringsKt__StringsKt;->trim(Ljava/lang/CharSequence;)Ljava/lang/CharSequence;"
			if !trim || !s.finalStringRegister(signature, at-1, callArgumentRegister(call, 0), depth+1, visiting) {
				return false
			}
		case strings.HasPrefix(n.op, "iget") || strings.HasPrefix(n.op, "sget"):
			if !strings.HasSuffix(f[len(f)-1], ":Ljava/lang/String;") {
				return false
			}
		default:
			return false
		}
	}
	return true
}
