package dataflow

import "strings"

// IsLocalTextInputSource identifies only direct local UI text reads. Every
// merged origin must qualify: a retained UI label cannot hide an absorbed IPC,
// clipboard, network or unknown source after flow deduplication.
func IsLocalTextInputSource(source string) bool {
	for _, origin := range strings.Split(source, " | ") {
		switch origin {
		case "Landroid/widget/EditText;->getText()Landroid/text/Editable;",
			"Landroid/widget/TextView;->getText()Ljava/lang/CharSequence;":
		default:
			return false
		}
	}
	return source != ""
}

// Keep explicit component-selector operations visible to downstream typed
// conversion. Only the methods retained in this slice are inspected, and each
// method's selector index is built once for the backward-analysis run.
func (s *sliceState) componentSelectorSteps(path []Step, cache map[string][]Step) []Step {
	seen := map[string]bool{}
	var out []Step
	for _, step := range path {
		if seen[step.Method] {
			continue
		}
		seen[step.Method] = true
		items, known := cache[step.Method]
		if !known {
			method := s.methods[step.Method]
			for index, raw := range method.Body {
				if index&255 == 0 && s.interrupted() {
					return nil
				}
				if call, ok := parseInvoke(cleanSmali(raw)); ok && (methodMatches("Landroid/content/Intent;->parseUri", call.signature) || methodMatches("Landroid/content/Intent;->setClassName", call.signature)) {
					items = append(items, Step{Method: step.Method, Type: "component_selector", File: method.Path, Line: method.LineStart + index})
				}
			}
			cache[step.Method] = items
		}
		out = append(out, items...)
	}
	return out
}
