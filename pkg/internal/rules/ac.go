package rules

import (
	"maps"
	"slices"
)

// Aho-Corasick prefilter for condition matching.
//
// Non-exact conditions used to rescan the whole typed context slice for every
// condition value: ~300 file-scoped conditions × thousands of context strings
// per file × tens of thousands of files. The set of condition values is fixed
// at rule-load time, so we build one automaton per context kind and scan each
// context item exactly once, recording which condition values occur and whether
// they satisfy the token-boundary rules. Evaluation then becomes a map lookup.
//
// Semantics are identical to containsCondition: "substring" mode accepts any
// occurrence, token mode (the default) additionally requires the identifier
// boundary checks from token_match.go, and regex/exact conditions keep the
// original code path.

const (
	matchSub   uint8 = 1 << iota // occurrence satisfies a substring-mode condition
	matchToken                   // boundary-valid occurrence satisfies a token-mode condition
)

// acNode — узел автомата Ахо-Корасика. Переходы — плотный массив на 256 байт:
// сканирование идёт побайтно по десяткам мегабайт контекста на файл, и
// map-lookup на каждый байт был бы не быстрее strings.Index. -1 = нет перехода.
// Цена — ~1 КБ на узел при единицах тысяч узлов.
type acNode struct {
	next [256]int32
	fail int32
	out  []int32 // индексы паттернов, оканчивающихся в этом узле (включая через fail)
}

func newACNode() acNode {
	n := acNode{fail: -1}
	for i := range n.next {
		n.next[i] = -1
	}
	return n
}

type acAutomaton struct {
	nodes []acNode
}

func newACAutomaton() *acAutomaton {
	return &acAutomaton{nodes: []acNode{newACNode()}}
}

func (a *acAutomaton) addPattern(pat string, idx int32) {
	state := int32(0)
	for i := 0; i < len(pat); i++ {
		b := pat[i]
		next := a.nodes[state].next[b]
		if next < 0 {
			next = int32(len(a.nodes))
			a.nodes[state].next[b] = next
			a.nodes = append(a.nodes, newACNode())
		}
		state = next
	}
	a.nodes[state].out = append(a.nodes[state].out, idx)
}

// buildFailureLinks computes fail transitions (BFS) and merges each node's
// output with its failure target's, so a scan step reports every pattern that
// ends at the current position — including suffix overlaps.
func (a *acAutomaton) build() {
	queue := make([]int32, 0, len(a.nodes))
	for b := 0; b < 256; b++ {
		if next := a.nodes[0].next[b]; next >= 0 {
			a.nodes[next].fail = 0
			queue = append(queue, next)
		}
	}
	for head := 0; head < len(queue); head++ {
		v := queue[head]
		for b := 0; b < 256; b++ {
			u := a.nodes[v].next[b]
			if u < 0 {
				continue
			}
			queue = append(queue, u)
			f := a.nodes[v].fail
			for f > 0 && a.nodes[f].next[b] < 0 {
				f = a.nodes[f].fail
			}
			if nx := a.nodes[f].next[b]; nx >= 0 && nx != u {
				a.nodes[u].fail = nx
			} else {
				a.nodes[u].fail = 0
			}
			a.nodes[u].out = append(a.nodes[u].out, a.nodes[a.nodes[u].fail].out...)
		}
	}
}

// matchPattern — одно значение условия внутри kindMatcher. sub/token — какие
// режимы совпадения нужны хотя бы одному условию с этим значением.
type matchPattern struct {
	value string
	sub   bool
	token bool
}

// kindMatcher связывает автомат со списком паттернов одного вида контекста
// (api_call, string, combo, ...). kind — ключ верхнего уровня ctx.matched.
type kindMatcher struct {
	kind  string
	ac    *acAutomaton
	pats  []matchPattern
	byVal map[string]int32 // value → индекс в pats (слияние sub/token флагов)
}

func newKindMatcher(kind string) *kindMatcher {
	return &kindMatcher{kind: kind, ac: newACAutomaton(), byVal: make(map[string]int32)}
}

// add регистрирует значение условия. Пустые значения пропускаются —
// containsCondition на пустой substring всегда даёт false.
func (m *kindMatcher) add(value string, substring bool) {
	if value == "" {
		return
	}
	if idx, ok := m.byVal[value]; ok {
		m.pats[idx].sub = m.pats[idx].sub || substring
		m.pats[idx].token = m.pats[idx].token || !substring
		return
	}
	idx := int32(len(m.pats))
	m.byVal[value] = idx
	m.pats = append(m.pats, matchPattern{
		value: value,
		sub:   substring,
		token: !substring,
	})
}

func (m *kindMatcher) finish() {
	// Adjacent sorted patterns share their longest common prefix. Count
	// distinct prefixes to allocate the dense nodes once, without growing
	// and copying the entire trie. Keep original pattern IDs and order.
	count := 1
	prev := ""
	for _, value := range slices.Sorted(maps.Keys(m.byVal)) {
		i := 0
		for i < len(prev) && i < len(value) && prev[i] == value[i] {
			i++
		}
		count += len(value) - i
		prev = value
	}
	m.ac.nodes = make([]acNode, 1, count)
	m.ac.nodes[0] = newACNode()
	for idx, pat := range m.pats {
		m.ac.addPattern(pat.value, int32(idx))
	}
	m.ac.build()
}

// scan прогоняет автомат по элементам items и выставляет биты в inner —
// карте значений этого kind: ctx.matched[m.kind].
func (m *kindMatcher) scan(items []string, inner map[string]uint8) {
	if len(items) == 0 {
		return
	}
	ac := m.ac
	for _, item := range items {
		if item == "" {
			continue
		}
		state := int32(0)
		for i := 0; i < len(item); i++ {
			b := item[i]
			for state > 0 {
				if nx := ac.nodes[state].next[b]; nx >= 0 {
					state = nx
					goto advanced
				}
				state = ac.nodes[state].fail
			}
			state = ac.nodes[0].next[b]
		advanced:
			if state < 0 || len(ac.nodes[state].out) == 0 {
				continue
			}
			for _, pi := range ac.nodes[state].out {
				p := &m.pats[pi]
				cur := inner[p.value]
				need := uint8(0)
				if p.sub {
					need |= matchSub
				}
				if p.token {
					need |= matchToken
				}
				if cur&need == need {
					continue
				}
				start := i + 1 - len(p.value)
				if p.sub && cur&matchSub == 0 {
					inner[p.value] |= matchSub
				}
				if p.token && cur&matchToken == 0 && occurrenceTokenOK(item, start, p.value) {
					inner[p.value] |= matchToken
				}
			}
		}
	}
}

// occurrenceTokenOK повторяет boundary-правила tokenIndex для уже найденного
// вхождения sub в s на позиции i: identifier-границы по краям плюс
// camelCase-исключение lowercaseVerbPrefix.
func occurrenceTokenOK(s string, i int, sub string) bool {
	end := i + len(sub)
	checkStart := isIdentByte(sub[0])
	checkEnd := isIdentByte(sub[len(sub)-1])
	leftOK := !checkStart || i == 0 || !isIdentByte(s[i-1]) || lowercaseVerbPrefix(s, i, sub)
	rightOK := !checkEnd || end == len(s) || !isIdentByte(s[end])
	return leftOK && rightOK
}

// matcherKinds — виды контекста, которые обслуживает AC-префильтр. "fact"
// проверяется через map, "combo" ищет по объединённому allValues.
var matcherKinds = []string{"permission", "api_call", "pattern", "string", "class", "method", "combo"}

// buildKindMatchers собирает автоматы из всех загруженных правил (включая
// context-правила — они вычисляются как глушители на том же контексте).
// Вызывается под e.mu на запись вместе с recomputeCapabilitiesLocked.
func buildKindMatchers(rulesByCat map[string][]Rule) map[string]*kindMatcher {
	matchers := make(map[string]*kindMatcher, len(matcherKinds))
	for _, kind := range matcherKinds {
		matchers[kind] = newKindMatcher(kind)
	}
	for _, set := range rulesByCat {
		for i := range set {
			for j := range set[i].Conditions {
				cond := &set[i].Conditions[j]
				if cond.Exact || cond.MatchMode == "regex" {
					continue
				}
				substring := cond.MatchMode == "substring"
				if cond.Type == "combo" {
					for _, val := range cond.Values {
						matchers["combo"].add(val, substring)
					}
					continue
				}
				if m, ok := matchers[cond.Type]; ok {
					m.add(cond.Value, substring)
				}
			}
		}
	}
	out := make(map[string]*kindMatcher, len(matchers))
	for kind, m := range matchers {
		if len(m.pats) == 0 {
			continue
		}
		m.finish()
		out[kind] = m
	}
	return out
}

// prepareMatches один раз на контекст прогоняет AC-автоматы по всем
// индексируемым срезам и заполняет ctx.matched. Должен вызываться ПОСЛЕ
// BuildFor: combo-условия читают allValues.
func (e *Engine) prepareMatches(ctx *ConditionContext) {
	if ctx.matched != nil || len(e.matchers) == 0 {
		return
	}
	ctx.matched = make(map[string]map[string]uint8, len(e.matchers))
	for kind, m := range e.matchers {
		var items []string
		switch kind {
		case "permission":
			items = ctx.Permissions
		case "api_call":
			items = ctx.APICalls
		case "pattern":
			items = ctx.Patterns
		case "string":
			items = ctx.Strings
		case "class":
			items = ctx.Classes
		case "method":
			items = ctx.Methods
		case "combo":
			items = ctx.allValues
		}
		inner := make(map[string]uint8, len(m.pats))
		m.scan(items, inner)
		ctx.matched[kind] = inner
	}
}
