package pipeline

import (
	"slices"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// A bounded allocation-site analysis for app-defined listener interfaces.
// Concrete objects travel through actual call arguments and constructor field
// stores. A framework callback receives the same object that was registered.
// Interface implementations are never made reachable merely by their type.
const boundListenerFactLimit = 32768

type boundListenerObjects map[string]struct{}

type boundListenerEdge struct{ from, to string }

type boundListenerStore struct {
	field string
	word  int
}

type boundListenerResolver struct {
	nodes             map[string]manifestReachabilityNode
	byClass, bySig    map[string][]string
	supers            map[string]string
	classes           map[string]*types.SmaliClass
	ambiguous         map[string]bool
	constructorFields map[string]bool
	constructorStores map[string][]boundListenerStore
	objects           map[string]string // allocation site -> concrete class
	parameters        map[string]map[int]boundListenerObjects
	heap              map[string]boundListenerObjects // allocation site + field
	edges             map[boundListenerEdge]bool
	facts             int
	limited           bool
}

func newBoundListenerResolver(nodes map[string]manifestReachabilityNode, files map[string]*types.FileAnalysis, byClass, bySig map[string][]string, supers map[string]string) *boundListenerResolver {
	r := &boundListenerResolver{nodes: nodes, byClass: byClass, bySig: bySig, supers: supers,
		classes: map[string]*types.SmaliClass{}, ambiguous: map[string]bool{}, constructorFields: map[string]bool{}, constructorStores: map[string][]boundListenerStore{},
		objects: map[string]string{}, parameters: map[string]map[int]boundListenerObjects{}, heap: map[string]boundListenerObjects{}, edges: map[boundListenerEdge]bool{}}
	classFiles := map[string]string{}
	for _, n := range nodes {
		if n.leaf {
			continue
		}
		f := files[n.file]
		if f == nil || f.SmaliClass == nil {
			continue
		}
		key := boundListenerClassKey(n.class, f.SmaliClass.Name)
		if previous := classFiles[key]; previous != "" && previous != n.file {
			r.ambiguous[key] = true
		}
		classFiles[key], r.classes[key] = n.file, f.SmaliClass
	}
	// Mutable shared listener fields require stronger heap/lifetime analysis.
	// Only constructor-assigned instance fields are supported here.
	for _, n := range nodes {
		for _, field := range n.m.FieldAccesses {
			if !field.IsWrite {
				continue
			}
			key := boundListenerFieldKey(n.class, field.Class, field.Field, field.Type)
			valid := field.Op == "iput-object" && n.m.Name == "<init>"
			if c := files[n.file]; c == nil || c.SmaliClass == nil || serviceClassDescriptor(c.SmaliClass.Name) != serviceClassDescriptor(field.Class) {
				valid = false
			}
			if previous, exists := r.constructorFields[key]; exists {
				valid = valid && previous
			}
			r.constructorFields[key] = valid
		}
	}
	for key, n := range nodes {
		if n.m.Name == "<init>" && !n.leaf {
			r.constructorStores[key] = boundListenerConstructorStores(n, r.constructorFields)
		}
	}
	return r
}

func boundListenerClassKey(scope, class string) string {
	return scope + "\x00" + serviceClassDescriptor(class)
}

func boundListenerFieldKey(scope, class, field, typ string) string {
	return boundListenerClassKey(scope, class) + "->" + field + ":" + typ
}

func (r *boundListenerResolver) union(dst boundListenerObjects, src boundListenerObjects) bool {
	changed := false
	for object := range src {
		if _, exists := dst[object]; exists {
			continue
		}
		if r.facts >= boundListenerFactLimit {
			r.limited = true
			return changed
		}
		dst[object] = struct{}{}
		r.facts++
		changed = true
	}
	return changed
}

func (r *boundListenerResolver) parameter(method string, word int, objects boundListenerObjects) bool {
	if len(objects) == 0 {
		return false
	}
	if r.parameters[method] == nil {
		r.parameters[method] = map[int]boundListenerObjects{}
	}
	if r.parameters[method][word] == nil {
		r.parameters[method][word] = boundListenerObjects{}
	}
	return r.union(r.parameters[method][word], objects)
}

func (r *boundListenerResolver) methods(scope, class, signature string) []string {
	for depth := 0; class != "" && depth < 32; depth++ {
		key := boundListenerClassKey(scope, class)
		if r.ambiguous[key] {
			return nil
		}
		if found := r.bySig[key+"->"+signature]; len(found) > 0 {
			return found
		}
		class = r.supers[key]
	}
	return nil
}

func (r *boundListenerResolver) implements(scope, concrete, iface string) bool {
	iface = serviceClassDescriptor(iface)
	key := boundListenerClassKey(scope, iface)
	declaration := r.classes[key]
	// invoke-interface plus the concrete class's .implements declaration is
	// authoritative here. Recovered class flags can omit ACC_INTERFACE when
	// multiple modifiers are present; do not infer dispatch from flags alone.
	if declaration == nil || r.ambiguous[key] || serviceClassDescriptor(concrete) == iface {
		return false
	}
	queue := []string{concrete}
	seen := map[string]bool{}
	for len(queue) > 0 && len(seen) < 32 {
		current := serviceClassDescriptor(queue[0])
		queue = queue[1:]
		if current == iface {
			return true
		}
		key = boundListenerClassKey(scope, current)
		if seen[key] || r.ambiguous[key] {
			continue
		}
		seen[key] = true
		if c := r.classes[key]; c != nil {
			queue = append(queue, c.Interfaces...)
			if c.SuperClass != "" {
				queue = append(queue, c.SuperClass)
			}
		}
	}
	return false
}

func (r *boundListenerResolver) expand(reachable map[string]string) ([]boundListenerEdge, bool) {
	keys := make([]string, 0, len(reachable))
	for key := range reachable {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	changed := true
	for round := 0; changed && round < 32 && !r.limited; round++ {
		changed = false
		for _, key := range keys {
			if n := r.nodes[key]; !n.leaf {
				changed = r.scan(key, n) || changed
			}
		}
		if round == 31 && changed {
			r.limited = true
		}
	}
	out := make([]boundListenerEdge, 0, len(r.edges))
	for edge := range r.edges {
		out = append(out, edge)
	}
	slices.SortFunc(out, func(a, b boundListenerEdge) int {
		if c := strings.Compare(a.from, b.from); c != 0 {
			return c
		}
		return strings.Compare(a.to, b.to)
	})
	return out, r.limited
}

func (r *boundListenerResolver) scan(key string, n manifestReachabilityNode) bool {
	regs := map[string]boundListenerObjects{}
	canonical := func(reg string) string { return boundListenerRegister(n.m, reg) }
	for word, objects := range r.parameters[key] {
		regs[canonical("p"+strconv.Itoa(word))] = objects
	}
	callbacks := registeredReachabilityCallbacks(n.m)
	changed := false
	for index, ins := range n.m.Instructions {
		line := strings.TrimSpace(ins.Raw)
		if strings.HasPrefix(line, "invoke-") {
			call, ok := parseCryptoInvoke(line)
			if !ok {
				continue
			}
			owner, signature, ok := strings.Cut(call.raw, "->")
			if !ok {
				continue
			}
			targets := r.methods(n.class, owner, signature)
			if strings.HasPrefix(call.opcode, "invoke-interface") && len(call.registers) > 0 {
				for object := range regs[canonical(call.registers[0])] {
					concrete := r.objects[object]
					if !r.implements(n.class, concrete, owner) {
						continue
					}
					for _, target := range r.methods(n.class, concrete, signature) {
						method := r.nodes[target]
						if method.leaf || !method.m.Access.IsPublic() || method.m.Access.IsAbstract() {
							continue
						}
						r.edges[boundListenerEdge{key, target}] = true
						targets = append(targets, target)
					}
				}
			}
			for _, target := range targets {
				if r.nodes[target].leaf {
					continue
				}
				if r.nodes[target].m.Name == "<init>" {
					// Keep each constructor's receiver/argument pairing at this
					// call site. Merging formal parameters would cross-product
					// listeners belonging to different worker instances.
					if len(call.registers) > 0 {
						for _, store := range r.constructorStores[target] {
							if store.word >= len(call.registers) {
								continue
							}
							for receiver := range regs[canonical(call.registers[0])] {
								heapKey := receiver + "\x02" + store.field
								if r.heap[heapKey] == nil {
									r.heap[heapKey] = boundListenerObjects{}
								}
								changed = r.union(r.heap[heapKey], regs[canonical(call.registers[store.word])]) || changed
							}
						}
					}
					continue
				}
				for word, reg := range call.registers {
					changed = r.parameter(target, word, regs[canonical(reg)]) || changed
				}
			}
			// Preserve worker identity across a proven framework dispatch. A
			// listener stored on some unrelated worker cannot satisfy this read.
			for _, registration := range callbacks[ins.Line] {
				objects := regs[canonical(registration.register)]
				if len(objects) == 0 {
					continue
				}
				for object := range objects {
					c := r.objects[object]
					for depth := 0; c != "" && depth < 32; depth++ {
						for _, target := range r.byClass[boundListenerClassKey(n.class, c)] {
							if registration.matches(r.nodes[target].m) {
								changed = r.parameter(target, 0, boundListenerObjects{object: {}}) || changed
							}
						}
						c = r.supers[boundListenerClassKey(n.class, c)]
					}
				}
			}
			continue
		}
		parts := strings.FieldsFunc(line, func(c rune) bool { return c == ' ' || c == '\t' || c == ',' })
		if len(parts) < 2 {
			continue
		}
		op, dest := parts[0], canonical(parts[1])
		switch {
		case op == "new-instance" && len(parts) >= 3:
			class := serviceClassDescriptor(parts[2])
			classKey := boundListenerClassKey(n.class, class)
			if r.classes[classKey] == nil || r.ambiguous[classKey] {
				delete(regs, dest)
				continue
			}
			object := key + "\x01" + strconv.Itoa(index)
			r.objects[object] = class
			regs[dest] = boundListenerObjects{object: {}}
		case strings.HasPrefix(op, "move-object") && len(parts) >= 3:
			regs[dest] = regs[canonical(parts[2])]
		case op == "iget-object" && len(parts) >= 4:
			owner, field, typ, ok := boundListenerField(parts[3])
			values := boundListenerObjects{}
			if ok {
				fieldKey := boundListenerFieldKey(n.class, owner, field, typ)
				for receiver := range regs[canonical(parts[2])] {
					for object := range r.heap[receiver+"\x02"+fieldKey] {
						values[object] = struct{}{}
					}
				}
			}
			regs[dest] = values
		case op == "check-cast":
			// A cast is not an allocation or concrete dispatch proof.
		case strings.HasPrefix(op, "goto"), strings.HasSuffix(op, "switch"), strings.HasPrefix(op, "return"), strings.HasPrefix(op, "throw"):
			// No local value is carried across unconditional transfers here.
			clear(regs)
		case strings.HasPrefix(op, "if-"), strings.HasPrefix(op, "iput"), strings.HasPrefix(op, "sput"), strings.HasPrefix(op, "aput"), strings.HasPrefix(op, "monitor"):
		default:
			delete(regs, dest)
		}
	}
	return changed
}

func boundListenerField(value string) (owner, field, typ string, ok bool) {
	owner, rest, ok := strings.Cut(value, "->")
	if !ok {
		return "", "", "", false
	}
	field, typ, ok = strings.Cut(rest, ":")
	return owner, field, typ, ok && owner != "" && field != "" && strings.HasPrefix(typ, "L") && strings.HasSuffix(typ, ";")
}

func boundListenerConstructorStores(n manifestReachabilityNode, allowed map[string]bool) []boundListenerStore {
	if n.m.HasTryCatch {
		return nil
	}
	origins := map[string]int{}
	for word := 0; word < boundListenerParameterWords(n.m); word++ {
		origins[boundListenerRegister(n.m, "p"+strconv.Itoa(word))] = word
	}
	var out []boundListenerStore
	written := map[string]bool{}
	for _, ins := range n.m.Instructions {
		parts := strings.FieldsFunc(strings.TrimSpace(ins.Raw), func(c rune) bool { return c == ' ' || c == '\t' || c == ',' })
		if len(parts) == 0 {
			continue
		}
		op := parts[0]
		if strings.HasPrefix(op, "if-") || strings.HasPrefix(op, "goto") || strings.HasSuffix(op, "switch") {
			return nil
		}
		if len(parts) < 2 || strings.HasPrefix(op, "invoke-") || strings.HasPrefix(op, "return") {
			continue
		}
		dest := boundListenerRegister(n.m, parts[1])
		if op == "iput-object" && len(parts) >= 4 {
			owner, field, typ, ok := boundListenerField(parts[3])
			fieldKey := boundListenerFieldKey(n.class, owner, field, typ)
			if !ok || !allowed[fieldKey] {
				continue
			}
			if written[fieldKey] {
				return nil
			}
			written[fieldKey] = true
			source, sourceKnown := origins[dest]
			receiver, receiverKnown := origins[boundListenerRegister(n.m, parts[2])]
			if sourceKnown && source > 0 && receiverKnown && receiver == 0 {
				out = append(out, boundListenerStore{fieldKey, source})
			}
			continue
		}
		if strings.HasPrefix(op, "move-object") && len(parts) >= 3 {
			if source, known := origins[boundListenerRegister(n.m, parts[2])]; known {
				origins[dest] = source
			} else {
				delete(origins, dest)
			}
		} else if !strings.HasPrefix(op, "iput") && !strings.HasPrefix(op, "sput") && !strings.HasPrefix(op, "aput") && op != "check-cast" {
			delete(origins, dest)
		}
	}
	return out
}

func boundListenerParameterWords(m *types.SmaliMethod) int {
	words := 0
	if !m.Access.IsStatic() {
		words++
	}
	for params := m.Params; params != ""; {
		array := false
		for strings.HasPrefix(params, "[") {
			array, params = true, params[1:]
		}
		if params == "" {
			return -1
		}
		words++
		if params[0] == 'L' {
			end := strings.IndexByte(params, ';')
			if end < 0 {
				return -1
			}
			params = params[end+1:]
		} else {
			if !array && (params[0] == 'J' || params[0] == 'D') {
				words++
			}
			params = params[1:]
		}
	}
	return words
}

// Dalvik's pN and trailing vN parameter spellings alias the same word. The
// recovered sample uses v registers even in constructors with .param pN.
func boundListenerRegister(m *types.SmaliMethod, reg string) string {
	if !strings.HasPrefix(reg, "p") {
		return reg
	}
	index, err := strconv.Atoi(reg[1:])
	if err != nil || index < 0 {
		return reg
	}
	base := m.Locals
	if m.Registers > 0 {
		words := boundListenerParameterWords(m)
		if words < 0 {
			return reg
		}
		base = m.Registers - words
	}
	if base < 0 {
		return reg
	}
	return "v" + strconv.Itoa(base+index)
}
