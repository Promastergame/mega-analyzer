package apkloader

// IsWSHJScript identifies Windows Script Host APIs in source tokens rather
// than in comments or quoted documentation. Known binary containers retain
// their format even if they also contain textual script API names.
func IsWSHJScript(data []byte) bool {
	return classifyBundle(data) == bundleJScript
}

// classifyTextScript deliberately walks the entire bounded input. A long
// comment prologue or a single multi-megabyte line must not hide script APIs.
// This is a lexical routing probe, not a JavaScript evaluator or parser.
func classifyTextScript(data []byte) (javascript, wsh bool) {
	if len(data) == 0 {
		return false, false
	}
	printable := 0
	for _, b := range data {
		if b == '\n' || b == '\r' || b == '\t' || (b >= 0x20 && b < 0x7f) {
			printable++
		}
	}
	if printable*100/len(data) < 85 {
		return false, false
	}
	var typedValue, saveToFile bool
	canRegex := true
	for i := 0; i < len(data); {
		i = skipScriptTrivia(data, i)
		if i >= len(data) {
			break
		}
		if data[i] == '/' && canRegex {
			i = scriptRegexEnd(data, i)
			canRegex = false
			continue
		}
		if data[i] == '\'' || data[i] == '"' || data[i] == '`' {
			quote := data[i]
			i++
			for i < len(data) {
				if data[i] == '\\' {
					i++
					if i < len(data) {
						i++
					}
					continue
				}
				b := data[i]
				i++
				if b == quote {
					break
				}
			}
			canRegex = false
			continue
		}
		if !scriptIdentifierStart(data[i]) {
			switch data[i] {
			case '=', '(', '[', '{', ':', ',', '!', '?', ';', '+', '-', '*', '%', '&', '|', '^', '~', '<', '>':
				canRegex = true
			default:
				canRegex = false
			}
			i++
			continue
		}
		start := i
		i++
		for i < len(data) && (scriptIdentifierStart(data[i]) || data[i] >= '0' && data[i] <= '9') {
			i++
		}
		// No allocation for an attacker-controlled megabyte identifier.
		if i-start > 32 {
			canRegex = false
			continue
		}
		token := string(data[start:i])
		switch token {
		case "return", "throw", "case", "delete", "void", "typeof", "yield", "await", "in", "instanceof":
			canRegex = true
		default:
			canRegex = false
		}
		switch token {
		case "var", "const", "let", "function", "require", "module", "MathJax":
			javascript = true
		case "ActiveXObject":
			next := skipScriptTrivia(data, i)
			if next < len(data) && data[next] == '(' {
				return true, true
			}
		case "WScript":
			next := skipScriptTrivia(data, i)
			if next < len(data) && data[next] == '.' {
				return true, true
			}
		case "nodeTypedValue":
			typedValue = true
		case "SaveToFile":
			next := skipScriptTrivia(data, i)
			saveToFile = next < len(data) && data[next] == '('
		}
		if typedValue && saveToFile {
			return true, true
		}
	}
	return javascript, false
}

// scriptRegexEnd skips a literal in an expression context, including escaped
// slashes and character classes. An unterminated literal consumes only its
// line so malformed source cannot cause repeated quadratic lookaheads.
func scriptRegexEnd(data []byte, at int) int {
	at++
	class := false
	for at < len(data) {
		b := data[at]
		at++
		if b == '\n' || b == '\r' {
			return at
		}
		if b == '\\' {
			if at < len(data) {
				at++
			}
			continue
		}
		if b == '[' {
			class = true
		} else if b == ']' {
			class = false
		} else if b == '/' && !class {
			for at < len(data) && scriptIdentifierStart(data[at]) {
				at++
			}
			return at
		}
	}
	return at
}

func scriptIdentifierStart(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_' || b == '$'
}

func skipScriptTrivia(data []byte, at int) int {
	for at < len(data) {
		switch data[at] {
		case ' ', '\t', '\r', '\n', '\v', '\f':
			at++
			continue
		case '/':
			if at+1 < len(data) && data[at+1] == '/' {
				at += 2
				for at < len(data) && data[at] != '\n' {
					at++
				}
				continue
			}
			if at+1 < len(data) && data[at+1] == '*' {
				at += 2
				for at+1 < len(data) && (data[at] != '*' || data[at+1] != '/') {
					at++
				}
				if at+1 >= len(data) {
					return len(data)
				}
				at += 2
				continue
			}
		}
		break
	}
	return at
}
