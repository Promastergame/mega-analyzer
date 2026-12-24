package networkrefs

import (
	"path/filepath"
	"sort"
	"strings"
)

// IsJavaScriptPath reports whether path names a JavaScript-family source
// file whose // and /* */ comments must be treated as non-executable text
// during URL extraction.
func IsJavaScriptPath(p string) bool {
	switch strings.ToLower(filepath.Ext(strings.ReplaceAll(p, "\\", "/"))) {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts":
		return true
	}
	return false
}

// JSCommentRanges returns the byte ranges of // line comments and /* */
// block comments in JavaScript source. String literals, template literal
// text and regex literals are honoured, so a "//" inside a string (as in
// "https://…") is not a comment. Ranges are sorted and non-overlapping.
func JSCommentRanges(content []byte) [][2]int {
	var ranges [][2]int
	type jsCtx struct {
		kind  byte // '\'' '"' '`' for literals, '{' for template ${…}
		depth int
	}
	var stack []jsCtx
	canRegex := true
	for i := 0; i < len(content); {
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			switch top.kind {
			case '\'', '"':
				if content[i] == '\\' {
					i += 2
					continue
				}
				if content[i] == top.kind {
					stack = stack[:len(stack)-1]
					canRegex = false
					i++
					continue
				}
				if content[i] == '\n' {
					// Unterminated string: abandon the literal and let
					// the newline be consumed as code trivia.
					stack = stack[:len(stack)-1]
					canRegex = false
					continue
				}
				i++
				continue
			case '`':
				if content[i] == '\\' {
					i += 2
					continue
				}
				if content[i] == '`' {
					stack = stack[:len(stack)-1]
					canRegex = false
					i++
					continue
				}
				if content[i] == '$' && i+1 < len(content) && content[i+1] == '{' {
					stack = append(stack, jsCtx{kind: '{', depth: 1})
					canRegex = true
					i += 2
					continue
				}
				i++
				continue
			}
		}
		c := content[i]
		// Template interpolation brace accounting.
		if len(stack) > 0 && stack[len(stack)-1].kind == '{' {
			if c == '{' {
				stack[len(stack)-1].depth++
				canRegex = true
				i++
				continue
			}
			if c == '}' {
				stack[len(stack)-1].depth--
				depth := stack[len(stack)-1].depth
				i++
				if depth == 0 {
					stack = stack[:len(stack)-1]
				} else {
					canRegex = false
				}
				continue
			}
		}
		switch {
		case c == '/' && i+1 < len(content) && content[i+1] == '/':
			start := i
			i += 2
			for i < len(content) && content[i] != '\n' {
				i++
			}
			ranges = append(ranges, [2]int{start, i})
		case c == '/' && i+1 < len(content) && content[i+1] == '*':
			start := i
			i += 2
			for i+1 < len(content) && (content[i] != '*' || content[i+1] != '/') {
				i++
			}
			if i+1 < len(content) {
				i += 2
			} else {
				i = len(content)
			}
			ranges = append(ranges, [2]int{start, i})
		case c == '\'' || c == '"' || c == '`':
			stack = append(stack, jsCtx{kind: c})
			i++
		case c == '/' && canRegex:
			i = jsRegexEnd(content, i)
			canRegex = false
		case isJSIdentifierStart(c):
			start := i
			i++
			for i < len(content) && (isJSIdentifierStart(content[i]) || content[i] >= '0' && content[i] <= '9') {
				i++
			}
			switch string(content[start:i]) {
			case "return", "throw", "case", "delete", "void", "typeof", "yield", "await", "in", "instanceof":
				canRegex = true
			default:
				canRegex = false
			}
		case c >= '0' && c <= '9':
			for i < len(content) && (content[i] >= '0' && content[i] <= '9' || content[i] >= 'a' && content[i] <= 'z' || content[i] >= 'A' && content[i] <= 'Z' || content[i] == '.' || content[i] == '_') {
				i++
			}
			canRegex = false
		default:
			switch c {
			case '=', '(', '[', '{', ':', ',', '!', '?', ';', '+', '-', '*', '%', '&', '|', '^', '~', '<', '>':
				canRegex = true
			default:
				canRegex = false
			}
			i++
		}
	}
	return ranges
}

// IsJSCommentOffset reports whether offset falls inside one of the sorted
// comment ranges returned by JSCommentRanges.
func IsJSCommentOffset(ranges [][2]int, offset int) bool {
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i][1] > offset })
	return i < len(ranges) && ranges[i][0] <= offset && offset < ranges[i][1]
}

// StripJSComments blanks comment bytes to spaces (newlines preserved), so
// offsets stay stable while comment text can no longer be scanned as code.
func StripJSComments(content []byte) []byte {
	ranges := JSCommentRanges(content)
	if len(ranges) == 0 {
		return content
	}
	out := append([]byte(nil), content...)
	for _, r := range ranges {
		for i := r[0]; i < r[1] && i < len(out); i++ {
			if out[i] != '\n' && out[i] != '\r' {
				out[i] = ' '
			}
		}
	}
	return out
}

func isJSIdentifierStart(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_' || b == '$'
}

// jsRegexEnd skips a regex literal starting at content[at] == '/', including
// escaped slashes and character classes. An unterminated literal consumes
// only its line.
func jsRegexEnd(content []byte, at int) int {
	at++
	class := false
	for at < len(content) {
		b := content[at]
		at++
		if b == '\n' || b == '\r' {
			return at
		}
		if b == '\\' {
			if at < len(content) {
				at++
			}
			continue
		}
		if b == '[' {
			class = true
		} else if b == ']' {
			class = false
		} else if b == '/' && !class {
			for at < len(content) && isJSIdentifierStart(content[at]) {
				at++
			}
			return at
		}
	}
	return at
}
